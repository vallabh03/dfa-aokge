import os

from dfa_aokge.cli import main


def test_cli_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    root = str(tmp_path / "store")
    base = ["--root", root, "--mhe-bits", "1536"]
    evidence = tmp_path / "e.bin"
    evidence.write_bytes(os.urandom(3000))
    assert main(base + ["init"]) == 0
    assert main(base + ["register", "--user", "alice", "--password", "pw", "--out", "alice.json"]) == 0
    assert main(base + ["enroll-custodian", "--party", "investigator"]) == 0
    assert main(base + ["enroll-custodian", "--party", "auditor"]) == 0
    assert main(base + ["login", "--cred", "alice.json", "--password", "pw"]) == 0
    assert main(base + ["store", "--cred", "alice.json", "--password", "pw", "--file", str(evidence),
                        "--case", "C1", "--custodians", "investigator,auditor"]) == 0
    out = capsys.readouterr().out
    evidence_id = [line for line in out.splitlines() if line.startswith("evidence ")][0].split()[1]
    assert main(base + ["list"]) == 0
    assert main(base + ["retrieve", "--cred", "alice.json", "--password", "pw", "--evidence", evidence_id,
                        "--custodians", "investigator,auditor", "--out", "rec.bin"]) == 0
    assert (tmp_path / "rec.bin").read_bytes() == evidence.read_bytes()
    assert main(base + ["audit", "--case", "C1", "--custodians", "investigator,auditor"]) == 0
    assert main(base + ["custody", "--evidence", evidence_id]) == 0
    assert main(base + ["ledger"]) == 0
    assert main(base + ["login", "--cred", "alice.json", "--password", "wrong"]) == 1
    assert main(base + ["retrieve", "--cred", "alice.json", "--password", "pw", "--evidence", evidence_id,
                        "--custodians", "investigator"]) == 1
