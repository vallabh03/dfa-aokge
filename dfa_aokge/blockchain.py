"""
Blockchain-based evidence ledger and distributed peer storage (Section III-E).

The paper stores evidence on a BC ledger shared between peers.  Locally this
is modelled with two pieces:

``PeerNetwork``
    ``n`` peer directories under ``<root>/peers``.  Ciphertext is split into
    fixed size shards; each shard is written to ``replication`` peers chosen
    round-robin, so the loss or corruption of a peer can be tolerated.  Each
    shard is addressed by its SHA-256, which doubles as the Merkle leaf.

``Ledger``
    An append-only JSON hash chain.  Every block carries the previous hash, a
    light proof-of-work nonce, the Merkle root of the shards, the location map
    and an SBVM seal (HMAC by the authentication server).  ``verify_chain``
    re-hashes every block and checks every link, which is the paper's
    *evidence verification*.
"""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .utils import canonical_json, read_json, sha256_hex, write_json


class LedgerError(Exception):
    pass


# ------------------------------------------------------------------ Merkle tree
def merkle_root(leaves: List[str]) -> str:
    if not leaves:
        return sha256_hex(b"")
    level = [bytes.fromhex(x) for x in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


# ---------------------------------------------------------------- Peer network
class PeerNetwork:
    def __init__(self, root: str, n_peers: int = 4, replication: int = 2, shard_size: int = 64 * 1024) -> None:
        self.root = os.path.join(root, "peers")
        self.n_peers = max(1, n_peers)
        self.replication = max(1, min(replication, self.n_peers))
        self.shard_size = shard_size
        for i in range(self.n_peers):
            os.makedirs(self.peer_dir(i), exist_ok=True)

    def peer_dir(self, idx: int) -> str:
        return os.path.join(self.root, f"peer_{idx}")

    def _shard_path(self, peer: int, digest: str) -> str:
        return os.path.join(self.peer_dir(peer), digest + ".shard")

    def distribute(self, data: bytes) -> Tuple[List[str], Dict[str, List[int]]]:
        """Split ``data`` into shards and store replicas. Returns (leaf hashes, map)."""
        shards = [data[i:i + self.shard_size] for i in range(0, len(data), self.shard_size)] or [b""]
        leaves: List[str] = []
        location: Dict[str, List[int]] = {}
        for idx, shard in enumerate(shards):
            digest = sha256_hex(shard)
            peers = [(idx + k) % self.n_peers for k in range(self.replication)]
            for peer in peers:
                with open(self._shard_path(peer, digest), "wb") as fh:
                    fh.write(shard)
            leaves.append(digest)
            location[digest] = peers
        return leaves, location

    def collect(self, leaves: List[str], location: Dict[str, List[int]]) -> Tuple[bytes, List[str]]:
        """Reassemble the data, verifying each shard and healing bad replicas."""
        out = bytearray()
        notes: List[str] = []
        for digest in leaves:
            good: Optional[bytes] = None
            bad_peers: List[int] = []
            for peer in location.get(digest, []):
                path = self._shard_path(peer, digest)
                if not os.path.exists(path):
                    bad_peers.append(peer)
                    continue
                with open(path, "rb") as fh:
                    blob = fh.read()
                if sha256_hex(blob) == digest:
                    good = blob
                    break
                bad_peers.append(peer)
            if good is None:
                raise LedgerError(f"shard {digest[:12]} unrecoverable: all replicas missing or tampered")
            for peer in bad_peers:  # self-healing from a verified replica
                with open(self._shard_path(peer, digest), "wb") as fh:
                    fh.write(good)
                notes.append(f"shard {digest[:12]} restored on peer_{peer}")
            out += good
        return bytes(out), notes

    def audit(self, leaves: List[str], location: Dict[str, List[int]]) -> Dict[str, Any]:
        report = {"shards": len(leaves), "replicas_ok": 0, "replicas_bad": 0, "bad": []}
        for digest in leaves:
            for peer in location.get(digest, []):
                path = self._shard_path(peer, digest)
                ok = os.path.exists(path)
                if ok:
                    with open(path, "rb") as fh:
                        ok = sha256_hex(fh.read()) == digest
                if ok:
                    report["replicas_ok"] += 1
                else:
                    report["replicas_bad"] += 1
                    report["bad"].append({"shard": digest, "peer": peer})
        return report


# ---------------------------------------------------------------------- Ledger
@dataclass
class Block:
    index: int
    timestamp: int
    kind: str                       # "genesis" | "evidence" | "custody"
    payload: Dict[str, Any]
    prev_hash: str
    nonce: int = 0
    hash: str = ""
    sbvm_tag: str = ""

    def header(self) -> Dict[str, Any]:
        return {"index": self.index, "timestamp": self.timestamp, "kind": self.kind,
                "payload": self.payload, "prev_hash": self.prev_hash, "nonce": self.nonce}

    def compute_hash(self) -> str:
        return sha256_hex(canonical_json(self.header()))

    def to_dict(self) -> Dict[str, Any]:
        d = self.header()
        d.update({"hash": self.hash, "sbvm_tag": self.sbvm_tag})
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Block":
        return cls(d["index"], d["timestamp"], d["kind"], d["payload"], d["prev_hash"],
                   d.get("nonce", 0), d.get("hash", ""), d.get("sbvm_tag", ""))


class Ledger:
    def __init__(self, root: str, difficulty_bits: int = 12,
                 sealer: Optional[Callable[[Dict[str, Any]], str]] = None,
                 verifier: Optional[Callable[[Dict[str, Any]], bool]] = None) -> None:
        self.path = os.path.join(root, "ledger.json")
        self.difficulty_bits = difficulty_bits
        self.sealer = sealer
        self.verifier = verifier
        raw = read_json(self.path, None)
        if raw is None:
            genesis = self._mine(Block(0, int(time.time()), "genesis", {"note": "DFA-AOKGE ledger"}, "0" * 64))
            self.blocks: List[Block] = [genesis]
            self._save()
        else:
            self.blocks = [Block.from_dict(b) for b in raw]

    # -------------------------------------------------------------- internals
    def _save(self) -> None:
        write_json(self.path, [b.to_dict() for b in self.blocks])

    def _meets_difficulty(self, h: str) -> bool:
        return int(h, 16) >> (256 - self.difficulty_bits) == 0

    def _mine(self, block: Block) -> Block:
        while True:
            h = block.compute_hash()
            if self._meets_difficulty(h):
                block.hash = h
                break
            block.nonce += 1
        if self.sealer:
            block.sbvm_tag = self.sealer(block.to_dict())
        return block

    # ----------------------------------------------------------------- public
    @property
    def last(self) -> Block:
        return self.blocks[-1]

    def append(self, kind: str, payload: Dict[str, Any]) -> Block:
        block = self._mine(Block(len(self.blocks), int(time.time()), kind, payload, self.last.hash))
        self.blocks.append(block)
        self._save()
        return block

    def find(self, predicate: Callable[[Block], bool]) -> List[Block]:
        return [b for b in self.blocks if predicate(b)]

    def verify_block(self, block: Block) -> List[str]:
        problems: List[str] = []
        if block.compute_hash() != block.hash:
            problems.append(f"block {block.index}: hash mismatch (contents altered)")
        if not self._meets_difficulty(block.hash):
            problems.append(f"block {block.index}: proof of work invalid")
        if self.verifier and not self.verifier(block.to_dict()):
            problems.append(f"block {block.index}: SBVM seal invalid")
        return problems

    def verify_chain(self) -> Tuple[bool, List[str]]:
        problems: List[str] = []
        for i, block in enumerate(self.blocks):
            problems += self.verify_block(block)
            if i and block.prev_hash != self.blocks[i - 1].hash:
                problems.append(f"block {block.index}: broken link to block {i - 1}")
            if block.index != i:
                problems.append(f"block at position {i} has index {block.index}")
        return not problems, problems
