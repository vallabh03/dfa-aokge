import json
import os

import pytest

from dfa_aokge import DFAAOKGE
from dfa_aokge.forensics import collect_directory
from dfa_aokge.mhe import Ciphertext
from dfa_aokge.sbvm import AuthError
from dfa_aokge.storage import StorageError

CUSTODIANS = ["investigator", "auditor"]


@pytest.fixture
def model(tmp_path):
    m = DFAAOKGE(str(tmp_path / "store"), n_peers=3, replication=2, mhe_bits=1536,
                 difficulty_bits=8, keygen_pop=6, keygen_iter=3, shard_size=4096)
    for c in CUSTODIANS:
        m.enroll_custodian(c)
    return m


@pytest.fixture
def evidence_file(tmp_path):
    p = tmp_path / "image.bin"
    p.write_bytes(os.urandom(20_000))
    return str(p)


def test_store_verify_retrieve_roundtrip(model, evidence_file):
    cred = model.register_user("alice", "pw")
    session = model.login(cred, "pw")
    rec = model.store_evidence(session, evidence_file, "C1", CUSTODIANS)
    assert rec.shards == 5 and rec.block_index == 1
    assert model.verify_evidence(rec.evidence_id, session).ok
    keys = model.load_custodian_keys(CUSTODIANS)
    res = model.retrieve_evidence(session, rec.evidence_id, keys)
    with open(evidence_file, "rb") as fh:
        assert res.data == fh.read()
    actions = [e["action"] for e in model.custody_trail(rec.evidence_id)]
    assert actions == ["EVIDENCE", "STORE", "VERIFY", "RETRIEVE"]
    # reopening the store from disk keeps everything
    reopened = DFAAOKGE(model.root, mhe_bits=1536, difficulty_bits=8)
    assert reopened.ledger.verify_chain()[0]
    assert reopened.retrieve_evidence(reopened.login(cred, "pw"), rec.evidence_id, keys).data == res.data


def test_requires_all_custodians_and_shares_work(model, evidence_file):
    session = model.login(model.register_user("alice", "pw"), "pw")
    rec = model.store_evidence(session, evidence_file, "C1", CUSTODIANS)
    keys = model.load_custodian_keys(CUSTODIANS)
    with pytest.raises(StorageError, match="unwrap"):
        model.retrieve_evidence(session, rec.evidence_id, {"investigator": keys["investigator"]})
    wrapped = [Ciphertext.from_dict(d) for d in model._load_manifest(rec.evidence_id)["mhe"]["wrapped_dek"]]
    shares = [{pid: model.mhe.partial_decrypt(ct, kp) for pid, kp in keys.items()} for ct in wrapped]
    assert len(model.retrieve_evidence(session, rec.evidence_id, decryption_shares=shares).data) == 20_000


def test_roles_and_sessions(model, evidence_file):
    auditor = model.login(model.register_user("bob", "pw", role="auditor"), "pw")
    with pytest.raises(AuthError, match="role"):
        model.store_evidence(auditor, evidence_file, "C1", CUSTODIANS)
    model.logout(auditor)
    with pytest.raises(AuthError):
        model.store_evidence(auditor, evidence_file, "C1", CUSTODIANS)
    with pytest.raises(StorageError, match="unknown custodian"):
        inv = model.login(model.register_user("al", "pw"), "pw")
        model.store_evidence(inv, evidence_file, "C1", ["nobody"])


def test_tamper_detection(model, evidence_file):
    cred = model.register_user("alice", "pw")
    session = model.login(cred, "pw")
    rec = model.store_evidence(session, evidence_file, "C1", CUSTODIANS)
    keys = model.load_custodian_keys(CUSTODIANS)
    man = model._load_manifest(rec.evidence_id)
    leaf = man["shards"]["leaves"][1]
    # one replica tampered: verify fails, retrieve heals
    with open(os.path.join(model.peers.peer_dir(man["shards"]["location"][leaf][0]), leaf + ".shard"), "wb") as fh:
        fh.write(b"bad")
    assert not model.verify_evidence(rec.evidence_id).ok
    assert model.retrieve_evidence(session, rec.evidence_id, keys).notes
    assert model.verify_evidence(rec.evidence_id).ok
    # every replica tampered: unrecoverable
    for p in man["shards"]["location"][leaf]:
        with open(os.path.join(model.peers.peer_dir(p), leaf + ".shard"), "wb") as fh:
            fh.write(b"bad")
    with pytest.raises(StorageError, match="unrecoverable"):
        model.retrieve_evidence(session, rec.evidence_id, keys)
    # ledger tampered on disk
    with open(model.ledger.path, encoding="utf-8") as fh:
        chain = json.load(fh)
    chain[1]["payload"]["size"] = 1
    with open(model.ledger.path, "w", encoding="utf-8") as fh:
        json.dump(chain, fh)
    broken = DFAAOKGE(model.root, mhe_bits=1536, difficulty_bits=8)
    assert not broken.verify_evidence(rec.evidence_id).chain_ok
    with pytest.raises(StorageError, match="integrity"):
        broken.retrieve_evidence(broken.login(cred, "pw"), rec.evidence_id, keys)


def test_manifest_tamper_detected(model, evidence_file):
    session = model.login(model.register_user("alice", "pw"), "pw")
    rec = model.store_evidence(session, evidence_file, "C1", CUSTODIANS)
    path = model._manifest_path(rec.evidence_id)
    man = json.load(open(path, encoding="utf-8"))
    man["custodians"] = ["investigator"]
    json.dump(man, open(path, "w", encoding="utf-8"))
    rep = model.verify_evidence(rec.evidence_id)
    assert not rep.manifest_ok and not rep.ok


def test_homomorphic_audit(model, tmp_path):
    session = model.login(model.register_user("alice", "pw"), "pw")
    sizes = [1024, 3000, 10 * 1024]
    for i, s in enumerate(sizes):
        f = tmp_path / f"f{i}.bin"
        f.write_bytes(b"a" * s)
        model.store_evidence(session, str(f), "CASE", CUSTODIANS)
    other = tmp_path / "other.bin"
    other.write_bytes(b"b" * 5000)
    model.store_evidence(session, str(other), "OTHER", CUSTODIANS)
    keys = model.load_custodian_keys(CUSTODIANS)
    report = model.homomorphic_audit("CASE", keys)
    assert report["evidence_count"] == 3
    assert report["total_size_kb"] == sum((s + 1023) // 1024 for s in sizes)
    assert report["references"] == ["auditor", "investigator"]


def test_forensic_collection(tmp_path, model):
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / "a.txt").write_text("hello")
    (src / "sub" / "b.bin").write_bytes(b"\x00" * 100)
    out = str(tmp_path / "pkg.tar")
    man = collect_directory(str(src), out, collector="tester")
    assert man["file_count"] == 2 and os.path.exists(out)
    import tarfile
    with tarfile.open(out) as tar:
        assert sorted(tar.getnames()) == ["MANIFEST.json", "data/a.txt", "data/sub/b.bin"]
    session = model.login(model.register_user("alice", "pw"), "pw")
    rec = model.store_evidence(session, out, "C1", CUSTODIANS, "package")
    assert model.verify_evidence(rec.evidence_id).ok
