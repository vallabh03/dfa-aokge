"""
DFA-AOKGE secure storage model - the facade that wires the components into
the evidence pipeline of Fig. 1 in the paper.

    user  --SBVM auth-->  Authentication Server
          --store------>  EEO key generation  ->  AES-256-GCM (data)
                          MHE wrap of the data key under the custodians' keys
                          shards replicated across local peers
                          block (Merkle root + metadata) appended to the ledger
          --retrieve--->  chain / block / shard verification
                          joint MHE unwrap (all custodians)  ->  AES decrypt
          --verify----->  chain + seal + Merkle + replica audit (no keys needed)
          --audit------>  homomorphic sum over per-evidence ciphertexts

Every store / retrieve / verify event is itself recorded on the ledger, which
gives an immutable chain of custody.
"""
from __future__ import annotations

import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .blockchain import Block, Ledger, LedgerError, PeerNetwork, merkle_root
from .keygen import OptimalKeyGenerator
from .mhe import MHE, Ciphertext, KeyPair, MHEError
from .sbvm import AuthenticationServer, AuthError, Credential, SBVMClient, Session
from .utils import Stopwatch, canonical_json, read_json, sha256_hex, write_json


class StorageError(Exception):
    pass


ROLES_CAN_STORE = {"investigator", "admin"}


@dataclass
class StoreReceipt:
    evidence_id: str
    case_id: str
    block_index: int
    block_hash: str
    merkle_root: str
    shards: int
    custodians: List[str]
    key_fitness: float
    timings_ms: Dict[str, float]

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class VerificationReport:
    evidence_id: str
    ok: bool
    chain_ok: bool
    block_ok: bool
    manifest_ok: bool
    shards_ok: bool
    merkle_ok: bool
    problems: List[str] = field(default_factory=list)
    shard_audit: Dict[str, Any] = field(default_factory=dict)
    timings_ms: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class RetrieveResult:
    evidence_id: str
    data: bytes
    filename: str
    sha256: str
    verification: VerificationReport
    timings_ms: Dict[str, float]
    notes: List[str] = field(default_factory=list)


class DFAAOKGE:
    """Secure storage model with authentication and optimal-key encryption."""

    def __init__(self, root: str = "storage", n_peers: int = 4, replication: int = 2,
                 mhe_bits: int = 2048, difficulty_bits: int = 12,
                 keygen_pop: int = 12, keygen_iter: int = 15, shard_size: int = 64 * 1024) -> None:
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.keygen = OptimalKeyGenerator(pop_size=keygen_pop, max_iter=keygen_iter)
        self.cas = AuthenticationServer(os.path.join(self.root, "cas"), keygen=self.keygen)
        self.mhe = MHE(bits=mhe_bits)
        self.peers = PeerNetwork(self.root, n_peers=n_peers, replication=replication, shard_size=shard_size)
        self.ledger = Ledger(self.root, difficulty_bits=difficulty_bits,
                             sealer=self.cas.seal_block, verifier=self.cas.verify_block)
        self.evidence_dir = os.path.join(self.root, "evidence")
        self.keys_dir = os.path.join(self.root, "custodian_keys")
        self.parties_path = os.path.join(self.root, "custodians.json")
        os.makedirs(self.evidence_dir, exist_ok=True)
        os.makedirs(self.keys_dir, exist_ok=True)
        self.parties: Dict[str, str] = read_json(self.parties_path, {})

    # ================================================================== users
    def register_user(self, user_id: str, password: str, role: str = "investigator") -> Credential:
        return self.cas.register(user_id, password, role)

    def login(self, credential: Credential, password: str) -> Session:
        return self.cas.authenticate(SBVMClient(credential, password).build_request())

    def logout(self, session: Session) -> None:
        self.cas.logout(session)

    # ============================================================= custodians
    def enroll_custodian(self, party_id: str, seed_with_eeo: bool = True) -> KeyPair:
        """Create an MHE key pair for a custodian (investigator, auditor, court ...)."""
        if party_id in self.parties:
            raise StorageError(f"custodian '{party_id}' already enrolled")
        seed = self.keygen.generate(context=f"DFA-AOKGE/MHE/{party_id}".encode()).key if seed_with_eeo else None
        kp = self.mhe.keygen(party_id, seed=seed)
        self.parties[party_id] = hex(kp.pk)
        write_json(self.parties_path, self.parties)
        # In a deployment the secret key never leaves the custodian; locally it
        # is kept in its own file so the CLI can play every role.
        write_json(os.path.join(self.keys_dir, f"{party_id}.sk.json"), {"party_id": party_id, "sk": hex(kp.sk), "pk": hex(kp.pk)})
        return kp

    def custodian_public_keys(self, party_ids: Iterable[str]) -> Dict[str, int]:
        pks = {}
        for pid in party_ids:
            if pid not in self.parties:
                raise StorageError(f"unknown custodian '{pid}'")
            pks[pid] = int(self.parties[pid], 16)
        return pks

    def load_custodian_key(self, party_id: str) -> KeyPair:
        d = read_json(os.path.join(self.keys_dir, f"{party_id}.sk.json"))
        if d is None:
            raise StorageError(f"no secret key available locally for '{party_id}'")
        return KeyPair(party_id, int(d["sk"], 16), int(d["pk"], 16))

    def load_custodian_keys(self, party_ids: Iterable[str]) -> Dict[str, KeyPair]:
        return {pid: self.load_custodian_key(pid) for pid in party_ids}

    # =============================================================== helpers
    def _manifest_path(self, evidence_id: str) -> str:
        return os.path.join(self.evidence_dir, f"{evidence_id}.json")

    def _load_manifest(self, evidence_id: str) -> Dict[str, Any]:
        m = read_json(self._manifest_path(evidence_id))
        if m is None:
            raise StorageError(f"unknown evidence id '{evidence_id}'")
        return m

    @staticmethod
    def _manifest_hash(manifest: Dict[str, Any]) -> str:
        return sha256_hex(canonical_json(manifest))

    def _evidence_block(self, evidence_id: str) -> Block:
        hits = self.ledger.find(lambda b: b.kind == "evidence" and b.payload.get("evidence_id") == evidence_id)
        if not hits:
            raise StorageError(f"no ledger block for evidence '{evidence_id}'")
        return hits[0]

    def _log_custody(self, evidence_id: str, action: str, user_id: str, detail: str = "") -> Block:
        return self.ledger.append("custody", {"evidence_id": evidence_id, "action": action,
                                              "user": user_id, "detail": detail, "at": int(time.time())})

    def _require(self, session: Session, roles: Optional[set] = None) -> Dict[str, Any]:
        rec = self.cas.check_session(session)
        if roles and rec["role"] not in roles:
            raise AuthError(f"role '{rec['role']}' is not allowed to perform this action")
        return rec

    # ================================================================= store
    def store_evidence(self, session: Session, path: str, case_id: str, custodians: List[str],
                       description: str = "") -> StoreReceipt:
        sw = Stopwatch()
        with sw.measure("auth_check"):
            self._require(session, ROLES_CAN_STORE)
        if not custodians:
            raise StorageError("at least one custodian is required")
        pks = self.custodian_public_keys(custodians)

        with open(path, "rb") as fh:
            plaintext = fh.read()
        plain_hash = sha256_hex(plaintext)
        evidence_id = uuid.uuid4().hex[:16]

        # 1. optimal key generation (KGT)
        with sw.measure("key_generation"):
            km = self.keygen.generate(context=f"DFA-AOKGE/DEK/{evidence_id}".encode())

        # 2. symmetric encryption of the evidence (ET)
        nonce = secrets.token_bytes(12)
        aad = f"{evidence_id}|{case_id}|{plain_hash}".encode()
        with sw.measure("encryption"):
            ciphertext = AESGCM(km.key).encrypt(nonce, plaintext, aad)
        cipher_hash = sha256_hex(ciphertext)

        # 3. distribute shards to peers + Merkle root
        with sw.measure("distribution"):
            leaves, location = self.peers.distribute(ciphertext)
            root = merkle_root(leaves)

        # 4. multikey homomorphic wrapping of the key and of audit metadata
        with sw.measure("mhe_wrap"):
            wrapped = [ct.to_dict() for ct in self.mhe.wrap_key(km.key, pks)]
            size_kb = (len(plaintext) + 1023) // 1024
            mhe_meta = {"size_kb": self.mhe.encrypt(size_kb, pks).to_dict(),
                        "count": self.mhe.encrypt(1, pks).to_dict()}

        manifest = {
            "evidence_id": evidence_id, "case_id": case_id, "owner": session.user_id,
            "filename": os.path.basename(path), "description": description,
            "size": len(plaintext), "sha256_plain": plain_hash, "sha256_cipher": cipher_hash,
            "cipher": "AES-256-GCM", "nonce": nonce.hex(), "aad": aad.decode(),
            "key_fitness": round(km.fitness, 6), "key_particle_sha256": sha256_hex(km.raw_particle),
            "custodians": sorted(custodians), "mhe": {"bits": self.mhe.pp.bits, "wrapped_dek": wrapped, "meta": mhe_meta},
            "shards": {"leaves": leaves, "location": location, "merkle_root": root, "shard_size": self.peers.shard_size},
            "created_at": int(time.time()),
        }
        write_json(self._manifest_path(evidence_id), manifest)

        # 5. evidence insertion on the ledger (EIT)
        with sw.measure("ledger_insert"):
            block = self.ledger.append("evidence", {
                "evidence_id": evidence_id, "case_id": case_id, "owner": session.user_id,
                "filename": manifest["filename"], "size": len(plaintext),
                "sha256_plain": plain_hash, "sha256_cipher": cipher_hash, "merkle_root": root,
                "shards": len(leaves), "custodians": sorted(custodians),
                "manifest_sha256": self._manifest_hash(manifest),
            })
        self._log_custody(evidence_id, "STORE", session.user_id, f"{len(plaintext)} bytes from {manifest['filename']}")
        return StoreReceipt(evidence_id, case_id, block.index, block.hash, root, len(leaves),
                            sorted(custodians), km.fitness, sw.timings)

    # ================================================================ verify
    def verify_evidence(self, evidence_id: str, session: Optional[Session] = None,
                        log: bool = True) -> VerificationReport:
        sw = Stopwatch()
        problems: List[str] = []
        with sw.measure("verification"):
            manifest = self._load_manifest(evidence_id)
            chain_ok, chain_problems = self.ledger.verify_chain()
            problems += chain_problems
            try:
                block = self._evidence_block(evidence_id)
                block_problems = self.ledger.verify_block(block)
                block_ok = not block_problems
                problems += block_problems
                manifest_ok = block.payload.get("manifest_sha256") == self._manifest_hash(manifest)
                if not manifest_ok:
                    problems.append("manifest does not match the hash recorded on the ledger")
            except StorageError as exc:
                block_ok = manifest_ok = False
                problems.append(str(exc))
            shards = manifest["shards"]
            audit = self.peers.audit(shards["leaves"], shards["location"])
            shards_ok = audit["replicas_bad"] == 0
            if not shards_ok:
                problems.append(f"{audit['replicas_bad']} shard replica(s) missing or tampered")
            merkle_ok = merkle_root(shards["leaves"]) == shards["merkle_root"]
            if not merkle_ok:
                problems.append("Merkle root mismatch")
        report = VerificationReport(evidence_id, not problems, chain_ok, block_ok, manifest_ok,
                                    shards_ok, merkle_ok, problems, audit, sw.timings)
        if log:
            user = session.user_id if session else "system"
            self._log_custody(evidence_id, "VERIFY", user, "ok" if report.ok else "; ".join(problems))
        return report

    # ============================================================== retrieve
    def retrieve_evidence(self, session: Session, evidence_id: str,
                          custodian_keys: Optional[Dict[str, KeyPair]] = None,
                          decryption_shares: Optional[List[Dict[str, int]]] = None,
                          out_path: Optional[str] = None) -> RetrieveResult:
        sw = Stopwatch()
        with sw.measure("auth_check"):
            self._require(session)
        manifest = self._load_manifest(evidence_id)
        report = self.verify_evidence(evidence_id, session, log=False)
        if not report.chain_ok or not report.block_ok or not report.manifest_ok:
            self._log_custody(evidence_id, "RETRIEVE-DENIED", session.user_id, "; ".join(report.problems))
            raise StorageError("integrity verification failed: " + "; ".join(report.problems))

        shards = manifest["shards"]
        with sw.measure("collection"):
            try:
                ciphertext, notes = self.peers.collect(shards["leaves"], shards["location"])
            except LedgerError as exc:
                self._log_custody(evidence_id, "RETRIEVE-DENIED", session.user_id, str(exc))
                raise StorageError(f"evidence unrecoverable: {exc}") from exc
        if sha256_hex(ciphertext) != manifest["sha256_cipher"]:
            self._log_custody(evidence_id, "RETRIEVE-DENIED", session.user_id, "ciphertext hash mismatch")
            raise StorageError("re-assembled ciphertext hash mismatch")

        with sw.measure("mhe_unwrap"):
            wrapped = [Ciphertext.from_dict(d) for d in manifest["mhe"]["wrapped_dek"]]
            try:
                if decryption_shares is not None:
                    dek = self.mhe.unwrap_key_with_shares(wrapped, decryption_shares)
                elif custodian_keys is not None:
                    dek = self.mhe.unwrap_key(wrapped, custodian_keys)
                else:
                    raise StorageError("custodian keys or decryption shares are required")
            except MHEError as exc:
                self._log_custody(evidence_id, "RETRIEVE-DENIED", session.user_id, str(exc))
                raise StorageError(f"cannot unwrap data key: {exc}") from exc

        with sw.measure("decryption"):
            try:
                plaintext = AESGCM(dek).decrypt(bytes.fromhex(manifest["nonce"]), ciphertext, manifest["aad"].encode())
            except Exception as exc:  # InvalidTag
                self._log_custody(evidence_id, "RETRIEVE-DENIED", session.user_id, "AES-GCM tag failure")
                raise StorageError("decryption failed (wrong key or tampered ciphertext)") from exc
        digest = sha256_hex(plaintext)
        if digest != manifest["sha256_plain"]:
            raise StorageError("plaintext hash does not match the evidence record")
        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "wb") as fh:
                fh.write(plaintext)
        self._log_custody(evidence_id, "RETRIEVE", session.user_id, f"by custodians {manifest['custodians']}")
        sw.timings.update({f"verify.{k}": v for k, v in report.timings_ms.items()})
        return RetrieveResult(evidence_id, plaintext, manifest["filename"], digest, report, sw.timings, notes)

    # ================================================================= audit
    def homomorphic_audit(self, case_id: str, custodian_keys: Dict[str, KeyPair]) -> Dict[str, Any]:
        """Sum per-evidence ciphertexts on the server side, decrypt only the totals."""
        manifests = [m for m in self.list_evidence(case_id)]
        if not manifests:
            raise StorageError(f"no evidence for case '{case_id}'")
        size_cts = [Ciphertext.from_dict(m["mhe"]["meta"]["size_kb"]) for m in manifests]
        count_cts = [Ciphertext.from_dict(m["mhe"]["meta"]["count"]) for m in manifests]
        total_size = self.mhe.eval_sum(size_cts)
        total_count = self.mhe.eval_sum(count_cts)
        return {
            "case_id": case_id,
            "references": list(total_size.references),
            "ciphertexts_combined": len(size_cts),
            "evidence_count": self.mhe.decrypt(total_count, custodian_keys),
            "total_size_kb": self.mhe.decrypt(total_size, custodian_keys),
        }

    # ============================================================== queries
    def list_evidence(self, case_id: Optional[str] = None) -> List[Dict[str, Any]]:
        out = []
        for name in sorted(os.listdir(self.evidence_dir)):
            if name.endswith(".json"):
                m = read_json(os.path.join(self.evidence_dir, name))
                if case_id is None or m.get("case_id") == case_id:
                    out.append(m)
        return out

    def custody_trail(self, evidence_id: str) -> List[Dict[str, Any]]:
        blocks = self.ledger.find(lambda b: b.payload.get("evidence_id") == evidence_id)
        return [{"block": b.index, "kind": b.kind, "time": b.timestamp,
                 "action": b.payload.get("action", "EVIDENCE"), "user": b.payload.get("user", b.payload.get("owner")),
                 "detail": b.payload.get("detail", ""), "hash": b.hash} for b in blocks]
