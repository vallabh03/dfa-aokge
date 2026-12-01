import io
import json
import os

import pytest

flask = pytest.importorskip("flask")

from dfa_aokge.webapp import create_app  # noqa: E402


@pytest.fixture
def client(tmp_path):
    app = create_app(str(tmp_path / "store"), mhe_bits=1536, n_peers=3, replication=2)
    app.config["TESTING"] = True
    app.config["MODEL"].keygen.pop_size = 6
    app.config["MODEL"].keygen.max_iter = 3
    return app.test_client()


def test_dashboard_flow(client):
    assert client.get("/").status_code == 200
    r = client.post("/register", data={"user": "alice", "password": "pw", "role": "investigator"})
    assert b"Credential for alice" in r.data
    cred = client.get("/credential.json").get_json()
    assert cred["user_id"] == "alice"
    for party in ("investigator", "auditor"):
        assert client.post("/custodians", data={"party": party}).status_code == 302
    # bad password rejected, good one accepted
    r = client.post("/login", data={"cred_json": json.dumps(cred), "password": "nope"})
    assert b"authentication rejected" in r.data
    r = client.post("/login", data={"cred_json": json.dumps(cred), "password": "pw"}, follow_redirects=True)
    assert b"SBVM authentication succeeded" in r.data
    payload = os.urandom(5000)
    r = client.post("/store", data={"file": (io.BytesIO(payload), "disk.img"), "case": "C1",
                                    "custodians": ["investigator", "auditor"]},
                    content_type="multipart/form-data")
    assert b"Stored" in r.data
    model = client.application.config["MODEL"]
    eid = model.list_evidence()[0]["evidence_id"]
    assert client.get(f"/evidence/{eid}").status_code == 200
    r = client.post(f"/evidence/{eid}/verify", follow_redirects=True)
    assert b"verification passed" in r.data
    r = client.post(f"/evidence/{eid}/retrieve", data={"custodians": ["investigator"]}, follow_redirects=True)
    assert b"retrieval refused" in r.data
    r = client.post(f"/evidence/{eid}/retrieve", data={"custodians": ["investigator", "auditor"]})
    assert r.status_code == 200 and r.data == payload
    r = client.post("/audit", data={"case": "C1", "custodians": ["investigator", "auditor"]})
    assert b"evidence count" in r.data
    assert client.get("/ledger").status_code == 200
    assert client.get("/health").get_json()["blocks"] >= 3
    assert b"log out" in client.get("/").data
    client.get("/logout")
    assert b"SBVM login" in client.get("/").data
