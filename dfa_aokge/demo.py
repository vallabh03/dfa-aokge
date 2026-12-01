"""Guided end-to-end demonstration of the DFA-AOKGE pipeline."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

from .forensics import collect_directory
from .sbvm import AuthError, SBVMClient
from .storage import DFAAOKGE, StorageError


def _banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def _fresh_root(root: str) -> str:
    """Remove a previous demo store; if the OS (or a sync client such as
    OneDrive) still holds it, fall back to a time-stamped sibling directory."""
    if os.path.exists(root):
        shutil.rmtree(root, ignore_errors=True)
    if os.path.exists(root):
        root = f"{root}_{int(time.time())}"
    return root


def run_demo(root: str = "storage_demo", verbose: bool = True) -> None:
    root = _fresh_root(root)
    model = DFAAOKGE(root, n_peers=4, replication=2)
    work = tempfile.mkdtemp(prefix="dfa_demo_")

    _banner("1. Registration with the authentication server (SBVM credentials)")
    alice = model.register_user("alice", "Alice#2025", role="investigator")
    bob = model.register_user("bob", "Bob#2025", role="auditor")
    print("alice registered -> ID, secret code, circle origin & radius returned to her")
    print(f"   secret code: {alice.secret_code[:8]}...  origin: ({str(alice.origin[0])[:10]}..., {str(alice.origin[1])[:10]}...)")

    _banner("2. SBVM authentication: time-stamped point on the user's secret circle")
    req = SBVMClient(alice, "Alice#2025").build_request()
    print(f"   request -> ID={req['user_id']} TS={req['timestamp']} point=({req['point'][0][:12]}..., {req['point'][1][:12]}...)")
    session = model.login(alice, "Alice#2025")
    print(f"   accepted; session token {session.token[:16]}... expires at {session.expires_at}")
    for label, bad in [("wrong password", dict(SBVMClient(alice, "nope").build_request(), timestamp=req["timestamp"] + 1)),
                       ("replayed request", req)]:
        try:
            model.cas.authenticate(bad)
            print(f"   {label}: UNEXPECTEDLY ACCEPTED")
        except AuthError as exc:
            print(f"   {label}: rejected ({exc})")

    _banner("3. Custodians receive multikey homomorphic encryption key pairs (EEO seeded)")
    for party in ("investigator", "auditor", "court"):
        kp = model.enroll_custodian(party)
        print(f"   {party:<13} pk = {hex(kp.pk)[2:26]}...")

    _banner("4. Evidence collection from a local source")
    src = os.path.join(work, "suspect_laptop")
    os.makedirs(os.path.join(src, "Documents"))
    with open(os.path.join(src, "Documents", "notes.txt"), "w") as fh:
        fh.write("meeting at 23:00, bring the drive\n" * 50)
    with open(os.path.join(src, "browser_history.sqlite"), "wb") as fh:
        fh.write(os.urandom(200_000))
    package = os.path.join(work, "laptop_evidence.tar")
    manifest = collect_directory(src, package, collector="alice")
    print(f"   {manifest['file_count']} files packaged, {manifest['total_bytes']} bytes, sha256 {manifest['package_sha256'][:16]}...")

    _banner("5. Store: EEO key -> AES-256-GCM -> shards to peers -> MHE wrap -> ledger block")
    rec = model.store_evidence(session, package, "CASE-2025-017", ["investigator", "auditor", "court"], "laptop image")
    print(f"   evidence id {rec.evidence_id}; block #{rec.block_index} {rec.block_hash[:16]}...; {rec.shards} shards; key fitness {rec.key_fitness:.4f}")
    print("   timings (ms): " + ", ".join(f"{k}={v:.1f}" for k, v in rec.timings_ms.items()))
    print("   peer directories now hold:")
    for i in range(model.peers.n_peers):
        print(f"      peer_{i}: {len(os.listdir(model.peers.peer_dir(i)))} shard files")

    _banner("6. Verification without any secret key (EVT)")
    rep = model.verify_evidence(rec.evidence_id, session)
    print(f"   chain_ok={rep.chain_ok} block_seal_ok={rep.block_ok} manifest_ok={rep.manifest_ok} "
          f"shards_ok={rep.shards_ok} merkle_ok={rep.merkle_ok}  -> {'VERIFIED' if rep.ok else 'FAILED'} "
          f"({rep.timings_ms['verification']:.1f} ms)")

    _banner("7. Retrieval needs ALL custodians (multikey decryption)")
    partial = model.load_custodian_keys(["investigator", "auditor"])
    try:
        model.retrieve_evidence(session, rec.evidence_id, partial)
    except StorageError as exc:
        print(f"   with 2 of 3 keys: {exc}")
    keys = model.load_custodian_keys(["investigator", "auditor", "court"])
    res = model.retrieve_evidence(session, rec.evidence_id, keys, out_path=os.path.join(work, "recovered.tar"))
    with open(package, "rb") as fh:
        same = fh.read() == res.data
    print(f"   with 3 of 3 keys: {len(res.data)} bytes recovered, identical to original: {same}")
    print("   timings (ms): " + ", ".join(f"{k}={v:.1f}" for k, v in res.timings_ms.items()))

    _banner("8. Homomorphic audit: totals computed on ciphertexts, decrypted jointly")
    small = os.path.join(work, "memory.dmp")
    with open(small, "wb") as fh:
        fh.write(os.urandom(70_000))
    model.store_evidence(session, small, "CASE-2025-017", ["investigator", "auditor", "court"], "RAM dump")
    print("   " + json.dumps(model.homomorphic_audit("CASE-2025-017", keys)))

    _banner("9. Tamper detection: an attacker overwrites one shard replica on peer_0")
    man = model._load_manifest(rec.evidence_id)
    leaf = man["shards"]["leaves"][0]
    peer = man["shards"]["location"][leaf][0]
    with open(os.path.join(model.peers.peer_dir(peer), leaf + ".shard"), "wb") as fh:
        fh.write(b"tampered!")
    rep = model.verify_evidence(rec.evidence_id, session)
    print(f"   verify -> {'VERIFIED' if rep.ok else 'FAILED'}: {rep.problems}")
    res = model.retrieve_evidence(session, rec.evidence_id, keys)
    print(f"   retrieve still succeeds from the healthy replica; notes: {res.notes}")
    print(f"   re-verify after self-healing -> {'VERIFIED' if model.verify_evidence(rec.evidence_id, session).ok else 'FAILED'}")

    _banner("10. Tamper detection: ledger block edited on disk")
    ledger_path = model.ledger.path
    with open(ledger_path, "r", encoding="utf-8") as fh:
        chain = json.load(fh)
    chain[1]["payload"]["size"] = 1
    with open(ledger_path, "w", encoding="utf-8") as fh:
        json.dump(chain, fh)
    reloaded = DFAAOKGE(root)
    ok, problems = reloaded.ledger.verify_chain()
    print(f"   chain integrity after edit: {'OK' if ok else 'BROKEN'}")
    for p in problems:
        print("      -", p)
    try:
        reloaded.retrieve_evidence(reloaded.login(alice, "Alice#2025"), rec.evidence_id, keys)
    except StorageError as exc:
        print(f"   retrieval refused: {str(exc)[:90]}...")

    _banner("11. Chain of custody (immutable, from the ledger)")
    for ev in model.custody_trail(rec.evidence_id):
        print(f"   block {ev['block']:>3}  {ev['action']:<16} {ev['user']:<8} {ev['detail'][:60]}")

    shutil.rmtree(work, ignore_errors=True)
    print(f"\nDemo store left at: {os.path.abspath(root)}  (ledger.json, peers/, evidence/, cas/)")


if __name__ == "__main__":
    run_demo()
