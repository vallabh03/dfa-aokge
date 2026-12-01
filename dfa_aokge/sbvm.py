"""
Secure Block Verification Mechanism (SBVM) - Section III-C of the paper.

The (local) Authentication Server keeps, for every registered user, the
credentials ``ID``, a salted password hash ``PW``, a Secret Code ``SC`` and a
per-user *origin point* ``(Ox, Oy)`` with radius ``R`` of a circle

        (Ax - Ox)^2 + (By - Oy)^2 = R^2        (Eq. 13, computed mod p)

To log in, the user proves knowledge of SC *and* of the circle by presenting a
point (Ax, By) that lies on the circle and is bound to the current time stamp:

        t         = H(SC || ID || TS)  mod p
        (Ax, By)  = (Ox + R (1 - t^2) / (1 + t^2),  Oy + 2 R t / (1 + t^2))   mod p

Because p = 3 (mod 4), 1 + t^2 is never zero so the point always exists.  The
server recomputes t from the stored SC, checks the circle equation, rejects
stale or replayed time stamps and verifies the password.  An attacker who
captures one point cannot forge the next because the point changes with TS
and the origin is secret.

On success the server returns a session token (HMAC under the server key) and
a per-session secret key SK derived from the user's long term key, which the
paper says is produced by the optimiser at registration time.

The same server key is also used to *seal* ledger blocks (HMAC) so that
blocks can be verified as authentic before evidence is released - this is the
"secure block verification" part of the mechanism.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from .keygen import OptimalKeyGenerator
from .utils import canonical_json, ct_equal, hkdf, hmac_sha256, read_json, write_json

# secp256k1 field prime; p = 3 (mod 4) so -1 is a quadratic non-residue
PRIME = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


class AuthError(Exception):
    """Raised when authentication or block verification fails."""


def _h_int(*parts: bytes) -> int:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(2, "big"))
        h.update(p)
    return int.from_bytes(h.digest(), "big") % PRIME


def circle_point(origin: Tuple[int, int], radius: int, t: int) -> Tuple[int, int]:
    """Rational parametrisation of the circle - returns a point on it (mod p)."""
    ox, oy = origin
    d_inv = pow((1 + t * t) % PRIME, -1, PRIME)
    ax = (ox + radius * (1 - t * t) * d_inv) % PRIME
    by = (oy + 2 * radius * t * d_inv) % PRIME
    return ax, by


def on_circle(origin: Tuple[int, int], radius: int, point: Tuple[int, int]) -> bool:
    ox, oy = origin
    ax, by = point
    return ((ax - ox) ** 2 + (by - oy) ** 2 - radius * radius) % PRIME == 0


def derive_t(secret_code: str, user_id: str, timestamp: int) -> int:
    return _h_int(bytes.fromhex(secret_code), user_id.encode(), str(timestamp).encode())


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


@dataclass
class Credential:
    """What the user keeps after registration (the paper's ID / SC / origin)."""

    user_id: str
    secret_code: str
    origin: Tuple[int, int]
    radius: int

    def to_dict(self) -> Dict[str, Any]:
        return {"user_id": self.user_id, "secret_code": self.secret_code,
                "origin": [str(self.origin[0]), str(self.origin[1])], "radius": str(self.radius)}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Credential":
        return cls(d["user_id"], d["secret_code"], (int(d["origin"][0]), int(d["origin"][1])), int(d["radius"]))


@dataclass
class Session:
    user_id: str
    token: str
    session_key: bytes
    issued_at: int
    expires_at: int

    def to_dict(self) -> Dict[str, Any]:
        return {"user_id": self.user_id, "token": self.token, "session_key": self.session_key.hex(),
                "issued_at": self.issued_at, "expires_at": self.expires_at}


class SBVMClient:
    """Client side: builds the time-stamped circle point from the credential."""

    def __init__(self, credential: Credential, password: str) -> None:
        self.cred = credential
        self.password = password

    def build_request(self, timestamp: Optional[int] = None) -> Dict[str, Any]:
        """``timestamp`` is in milliseconds since the epoch (TS of the paper)."""
        ts = int(time.time() * 1000) if timestamp is None else timestamp
        t = derive_t(self.cred.secret_code, self.cred.user_id, ts)
        ax, by = circle_point(self.cred.origin, self.cred.radius, t)
        return {"user_id": self.cred.user_id, "password": self.password, "timestamp": ts,
                "point": [str(ax), str(by)]}


class AuthenticationServer:
    """Local stand-in for the paper's Cloud Authentication Server (CAS)."""

    def __init__(self, root: str, time_window: int = 60, session_ttl: int = 3600,
                 max_failures: int = 5, lockout_seconds: int = 300,
                 keygen: Optional[OptimalKeyGenerator] = None) -> None:
        self.root = root
        self.db_path = os.path.join(root, "cas_users.json")
        self.key_path = os.path.join(root, "cas_server.key")
        self.time_window = time_window
        self.session_ttl = session_ttl
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.keygen = keygen or OptimalKeyGenerator(pop_size=12, max_iter=15)
        os.makedirs(root, exist_ok=True)
        self.server_key = self._load_server_key()
        self.users: Dict[str, Dict[str, Any]] = read_json(self.db_path, {})
        self.sessions: Dict[str, Session] = {}

    # ----------------------------------------------------------------- storage
    def _load_server_key(self) -> bytes:
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as fh:
                return fh.read()
        key = secrets.token_bytes(32)
        with open(self.key_path, "wb") as fh:
            fh.write(key)
        return key

    def _save(self) -> None:
        write_json(self.db_path, self.users)

    # ------------------------------------------------------------ registration
    def register(self, user_id: str, password: str, role: str = "investigator") -> Credential:
        if not user_id or not password:
            raise AuthError("user id and password are required")
        if user_id in self.users:
            raise AuthError(f"user '{user_id}' already registered")
        salt = secrets.token_bytes(16)
        secret_code = secrets.token_hex(16)
        origin = (secrets.randbelow(PRIME), secrets.randbelow(PRIME))
        radius = secrets.randbelow(PRIME - 2) + 1
        # long-term user secret key SK from the optimal key generator
        sk = self.keygen.generate(context=f"DFA-AOKGE/SK/{user_id}".encode()).key
        self.users[user_id] = {
            "role": role,
            "salt": salt.hex(),
            "pw_hash": _hash_password(password, salt).hex(),
            "secret_code": secret_code,
            "origin": [str(origin[0]), str(origin[1])],
            "radius": str(radius),
            "sk": sk.hex(),
            "registered_at": int(time.time()),
            "last_timestamp": 0,
            "failures": 0,
            "locked_until": 0,
        }
        self._save()
        return Credential(user_id, secret_code, origin, radius)

    # ---------------------------------------------------------- authentication
    def authenticate(self, request: Dict[str, Any], now: Optional[int] = None) -> Session:
        """Verify an SBVM request.  ``now`` (seconds) can be injected for tests."""
        now_ms = int(time.time() * 1000) if now is None else now * 1000
        now = now_ms // 1000
        uid = request.get("user_id", "")
        rec = self.users.get(uid)
        if rec is None:
            raise AuthError("unknown user")
        if rec["locked_until"] > now:
            raise AuthError("account temporarily locked")

        def fail(msg: str) -> None:
            rec["failures"] += 1
            if rec["failures"] >= self.max_failures:
                rec["locked_until"] = now + self.lockout_seconds
                rec["failures"] = 0
            self._save()
            raise AuthError(msg)

        ts = int(request.get("timestamp", 0))
        if abs(now_ms - ts) > self.time_window * 1000:
            fail("time stamp outside the acceptance window")
        if ts <= rec["last_timestamp"]:
            fail("replayed time stamp")

        pw_hash = _hash_password(request.get("password", ""), bytes.fromhex(rec["salt"]))
        if not ct_equal(pw_hash, bytes.fromhex(rec["pw_hash"])):
            fail("invalid password")

        origin = (int(rec["origin"][0]), int(rec["origin"][1]))
        radius = int(rec["radius"])
        try:
            point = (int(request["point"][0]), int(request["point"][1]))
        except (KeyError, ValueError, TypeError, IndexError):
            fail("malformed circle point")
        if not on_circle(origin, radius, point):
            fail("point is not on the user's circle")
        expected = circle_point(origin, radius, derive_t(rec["secret_code"], uid, ts))
        if expected != point:
            fail("secret code / time stamp mismatch")

        rec["last_timestamp"] = ts
        rec["failures"] = 0
        self._save()

        nonce = secrets.token_hex(8)
        token = hmac_sha256(self.server_key, f"{uid}|{ts}|{nonce}".encode()).hex()
        session_key = hkdf(bytes.fromhex(rec["sk"]), 32, info=f"session|{ts}|{nonce}".encode())
        session = Session(uid, token, session_key, now, now + self.session_ttl)
        self.sessions[token] = session
        return session

    def check_session(self, session: Session, now: Optional[int] = None) -> Dict[str, Any]:
        now = int(time.time()) if now is None else now
        live = self.sessions.get(session.token)
        if live is None or not ct_equal(live.session_key, session.session_key):
            raise AuthError("unknown session token")
        if now > live.expires_at:
            del self.sessions[session.token]
            raise AuthError("session expired")
        return self.users[live.user_id]

    def logout(self, session: Session) -> None:
        self.sessions.pop(session.token, None)

    def role_of(self, user_id: str) -> str:
        return self.users[user_id]["role"]

    # ------------------------------------------------- secure block verification
    def seal_block(self, block: Dict[str, Any]) -> str:
        body = {k: v for k, v in block.items() if k != "sbvm_tag"}
        return hmac_sha256(self.server_key, b"SBVM-BLOCK|" + canonical_json(body)).hex()

    def verify_block(self, block: Dict[str, Any]) -> bool:
        tag = block.get("sbvm_tag")
        return bool(tag) and ct_equal(tag, self.seal_block(block))
