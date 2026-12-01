import os

import pytest

from dfa_aokge.blockchain import Ledger, LedgerError, PeerNetwork, merkle_root


def test_merkle_root_properties():
    a, b, c = (os.urandom(32).hex() for _ in range(3))
    assert merkle_root([a]) == a
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([a, b, c]) == merkle_root([a, b, c, c])


def test_peer_distribution_and_healing(tmp_path):
    net = PeerNetwork(str(tmp_path), n_peers=3, replication=2, shard_size=100)
    data = os.urandom(950)
    leaves, loc = net.distribute(data)
    assert len(leaves) == 10 and all(len(v) == 2 for v in loc.values())
    assert net.audit(leaves, loc)["replicas_bad"] == 0
    # corrupt one replica -> detected, healed on collect
    bad = os.path.join(net.peer_dir(loc[leaves[2]][0]), leaves[2] + ".shard")
    with open(bad, "wb") as fh:
        fh.write(b"x")
    assert net.audit(leaves, loc)["replicas_bad"] == 1
    back, notes = net.collect(leaves, loc)
    assert back == data and len(notes) == 1
    assert net.audit(leaves, loc)["replicas_bad"] == 0
    # corrupt every replica -> unrecoverable
    for p in loc[leaves[0]]:
        os.remove(os.path.join(net.peer_dir(p), leaves[0] + ".shard"))
    with pytest.raises(LedgerError):
        net.collect(leaves, loc)


def test_ledger_append_verify_and_tamper(tmp_path):
    led = Ledger(str(tmp_path), difficulty_bits=8, sealer=lambda b: "sealed", verifier=lambda b: b.get("sbvm_tag") == "sealed")
    b1 = led.append("evidence", {"evidence_id": "e1"})
    b2 = led.append("custody", {"evidence_id": "e1", "action": "VERIFY"})
    assert b2.prev_hash == b1.hash and led.verify_chain() == (True, [])
    led2 = Ledger(str(tmp_path), difficulty_bits=8, verifier=lambda b: b.get("sbvm_tag") == "sealed")
    assert len(led2.blocks) == 3 and led2.verify_chain()[0]
    led2.blocks[1].payload["evidence_id"] = "e9"
    ok, problems = led2.verify_chain()
    assert not ok and any("hash mismatch" in p for p in problems)
    led2.blocks[2].sbvm_tag = "forged"
    assert any("seal" in p for p in led2.verify_chain()[1])
