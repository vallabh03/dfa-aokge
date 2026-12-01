"""
Multikey Homomorphic Encryption (MHE) - Section III-D of the paper.

The paper describes the MKHE interface (Setup, KeyGen, Enc, Dec, Eval) of
Chen et al. (CCS 2019).  Lattice based CKKS is out of scope for a pure-Python
project, so this module implements a *multikey, additively homomorphic*
scheme with the same interface, built on exponential ElGamal in a 2048-bit
safe-prime group (RFC 3526 group 14):

    Setup      : pp = (p, g, q)                         q = (p-1)/2
    KeyGen(id) : sk_id <- [1, q),  pk_id = g^sk_id
    Enc(m, T)  : r <- [1, q);  c0 = g^m * (prod_{id in T} pk_id)^r ;  c1 = g^r
                 ct = (c0, {T: c1})           reference set T = {id1..idk}
    Eval(+)    : (c0, parts) + (c0', parts') = (c0*c0', parts U parts')
                 ct * k      = (c0^k, {T: c1^k})
    Dec(ct,{sk_id}) : g^m = c0 / prod_T c1_T^(sum_{id in T} sk_id);  m = dlog(g^m)

Properties matching the paper's definitions:
* a ciphertext encrypted under *one* key has reference set {id}; combining
  ciphertexts from different parties yields the union of the reference sets
  (ciphertext grows linearly in the number of distinct key sets - compact);
* decryption needs *every* secret key referenced by the ciphertext, and can be
  done jointly with ``partial_decrypt`` shares so no party reveals its key;
* semantic security follows from DDH in the group (fresh ``r`` per encryption).

The discrete log in Dec is recovered with baby-step giant-step, so messages
are bounded integers (``message_bound``).  Large payloads (the AES data key
and bulk evidence) are therefore handled hybrid-style: see ``wrap_key`` /
``unwrap_key`` which split a 256-bit key into 16-bit limbs.
"""
from __future__ import annotations

import math
import secrets
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .utils import hkdf

# RFC 3526, 2048-bit MODP group (group 14).  Safe prime: q = (p - 1) / 2.
P_2048 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

# RFC 3526, 1536-bit MODP group (group 5) - faster, for demos / benchmarks.
P_1536 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16)

GROUPS = {2048: P_2048, 1536: P_1536}


class MHEError(Exception):
    pass


@dataclass(frozen=True)
class PublicParams:
    p: int
    g: int
    q: int
    bits: int
    message_bound: int

    def to_dict(self) -> Dict[str, object]:
        return {"bits": self.bits, "g": self.g, "message_bound": self.message_bound}


@dataclass
class KeyPair:
    party_id: str
    sk: int
    pk: int

    def public(self) -> Dict[str, str]:
        return {"party_id": self.party_id, "pk": hex(self.pk)}


@dataclass
class Ciphertext:
    """c0 together with one c1 per reference set (sorted tuple of party ids)."""

    c0: int
    parts: Dict[Tuple[str, ...], int] = field(default_factory=dict)

    @property
    def references(self) -> Tuple[str, ...]:
        ids = set()
        for t in self.parts:
            ids.update(t)
        return tuple(sorted(ids))

    def to_dict(self) -> Dict[str, object]:
        return {"c0": hex(self.c0), "parts": [[list(t), hex(c1)] for t, c1 in self.parts.items()]}

    @classmethod
    def from_dict(cls, d: Dict[str, object]) -> "Ciphertext":
        parts = {tuple(t): int(c1, 16) for t, c1 in d["parts"]}  # type: ignore[index]
        return cls(int(d["c0"], 16), parts)  # type: ignore[arg-type]


class MHE:
    """Multikey additively-homomorphic encryption."""

    # Secret keys and encryption randomness are drawn from [1, 2^EXP_BITS):
    # the short-exponent discrete-log assumption keeps ~128-bit security in a
    # 2048-bit group while making exponentiation about 8x faster.
    EXP_BITS = 256

    def __init__(self, bits: int = 2048, message_bound: int = 1 << 24) -> None:
        if bits not in GROUPS:
            raise MHEError(f"unsupported group size {bits}; choose one of {sorted(GROUPS)}")
        p = GROUPS[bits]
        self.pp = PublicParams(p=p, g=2, q=(p - 1) // 2, bits=bits, message_bound=message_bound)
        self._exp_bound = min(self.pp.q - 2, 1 << self.EXP_BITS)
        self._baby_steps: Optional[Dict[int, int]] = None
        self._m: int = 0

    # ---------------------------------------------------------------- Setup/KeyGen
    @classmethod
    def setup(cls, bits: int = 2048, message_bound: int = 1 << 24) -> "MHE":
        return cls(bits, message_bound)

    def keygen(self, party_id: str, seed: Optional[bytes] = None) -> KeyPair:
        """KeyGen.  ``seed`` lets the optimiser-produced key material drive sk."""
        if seed is None:
            sk = secrets.randbelow(self._exp_bound - 1) + 1
        else:
            raw = hkdf(seed, 64, info=f"MHE/sk/{party_id}".encode())
            sk = int.from_bytes(raw, "big") % (self._exp_bound - 1) + 1
        return KeyPair(party_id, sk, pow(self.pp.g, sk, self.pp.p))

    # ------------------------------------------------------------------------ Enc
    def encrypt(self, m: int, public_keys: Dict[str, int]) -> Ciphertext:
        if not public_keys:
            raise MHEError("at least one public key is required")
        if not (0 <= m < self.pp.message_bound):
            raise MHEError(f"message must be in [0, {self.pp.message_bound})")
        p, g = self.pp.p, self.pp.g
        joint = 1
        for pk in public_keys.values():
            joint = joint * pk % p
        r = secrets.randbelow(self._exp_bound - 1) + 1
        c0 = pow(g, m, p) * pow(joint, r, p) % p
        c1 = pow(g, r, p)
        return Ciphertext(c0, {tuple(sorted(public_keys)): c1})

    # ----------------------------------------------------------------------- Eval
    def add(self, a: Ciphertext, b: Ciphertext) -> Ciphertext:
        p = self.pp.p
        parts = dict(a.parts)
        for t, c1 in b.parts.items():
            parts[t] = parts[t] * c1 % p if t in parts else c1
        return Ciphertext(a.c0 * b.c0 % p, parts)

    def scalar_mul(self, a: Ciphertext, k: int) -> Ciphertext:
        if k < 0:
            raise MHEError("scalar must be non-negative")
        p = self.pp.p
        return Ciphertext(pow(a.c0, k, p), {t: pow(c1, k, p) for t, c1 in a.parts.items()})

    def eval_sum(self, cts: Iterable[Ciphertext]) -> Ciphertext:
        acc: Optional[Ciphertext] = None
        for ct in cts:
            acc = ct if acc is None else self.add(acc, ct)
        if acc is None:
            raise MHEError("nothing to evaluate")
        return acc

    # ------------------------------------------------------------------------ Dec
    def partial_decrypt(self, ct: Ciphertext, key: KeyPair) -> int:
        """Share d_id = prod over parts referencing id of c1^sk_id."""
        p = self.pp.p
        share = 1
        for t, c1 in ct.parts.items():
            if key.party_id in t:
                share = share * pow(c1, key.sk, p) % p
        return share

    def combine(self, ct: Ciphertext, shares: Dict[str, int]) -> int:
        missing = [pid for pid in ct.references if pid not in shares]
        if missing:
            raise MHEError(f"missing decryption shares for {missing}")
        p = self.pp.p
        denom = 1
        for pid in ct.references:
            denom = denom * shares[pid] % p
        gm = ct.c0 * pow(denom, -1, p) % p
        return self._dlog(gm)

    def decrypt(self, ct: Ciphertext, secret_keys: Dict[str, KeyPair]) -> int:
        shares = {pid: self.partial_decrypt(ct, kp) for pid, kp in secret_keys.items() if pid in ct.references}
        return self.combine(ct, shares)

    # --------------------------------------------------------------- discrete log
    def _dlog(self, h: int) -> int:
        p, g = self.pp.p, self.pp.g
        if self._baby_steps is None:
            m = int(math.isqrt(self.pp.message_bound)) + 1
            table: Dict[int, int] = {}
            cur = 1
            for j in range(m):
                table.setdefault(cur, j)
                cur = cur * g % p
            self._baby_steps, self._m = table, m
        m = self._m
        factor = pow(pow(g, m, p), -1, p)  # g^{-m}
        gamma = h
        for i in range(m + 1):
            j = self._baby_steps.get(gamma)
            if j is not None:
                return i * m + j
            gamma = gamma * factor % p
        raise MHEError("decryption failed: wrong keys or message out of bound")

    # ---------------------------------------------------------- key encapsulation
    LIMB_BITS = 16

    def wrap_key(self, key: bytes, public_keys: Dict[str, int]) -> List[Ciphertext]:
        """Encrypt a symmetric key under the custodians' joint public key."""
        if (1 << self.LIMB_BITS) > self.pp.message_bound:
            raise MHEError("message bound too small for key wrapping")
        limbs = [int.from_bytes(key[i:i + 2], "big") for i in range(0, len(key), 2)]
        return [self.encrypt(limb, public_keys) for limb in limbs]

    def unwrap_key(self, wrapped: List[Ciphertext], secret_keys: Dict[str, KeyPair]) -> bytes:
        return b"".join(self.decrypt(ct, secret_keys).to_bytes(2, "big") for ct in wrapped)

    def unwrap_key_with_shares(self, wrapped: List[Ciphertext], shares: List[Dict[str, int]]) -> bytes:
        return b"".join(self.combine(ct, s).to_bytes(2, "big") for ct, s in zip(wrapped, shares))
