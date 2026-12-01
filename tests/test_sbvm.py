import time

import pytest

from dfa_aokge.keygen import OptimalKeyGenerator
from dfa_aokge.sbvm import (PRIME, AuthError, AuthenticationServer, Credential, SBVMClient,
                            circle_point, derive_t, on_circle)

FAST = OptimalKeyGenerator(pop_size=6, max_iter=3)


@pytest.fixture
def server(tmp_path):
    return AuthenticationServer(str(tmp_path), keygen=FAST)


def test_circle_parametrisation_is_on_circle():
    origin, radius = (12345, 67890), 777
    for t in (0, 1, 2, PRIME - 1, 98765432123456789):
        assert on_circle(origin, radius, circle_point(origin, radius, t))
    assert not on_circle(origin, radius, (origin[0] + 1, origin[1]))


def test_register_login_and_session(server):
    cred = server.register("alice", "secret")
    assert isinstance(cred, Credential)
    assert Credential.from_dict(cred.to_dict()) == cred
    session = server.authenticate(SBVMClient(cred, "secret").build_request())
    assert server.check_session(session)["role"] == "investigator"
    server.logout(session)
    with pytest.raises(AuthError):
        server.check_session(session)


def test_rejections(server):
    cred = server.register("bob", "pw")
    now = int(time.time() * 1000)
    client = SBVMClient(cred, "pw")
    with pytest.raises(AuthError, match="password"):
        server.authenticate(SBVMClient(cred, "wrong").build_request(now))
    with pytest.raises(AuthError, match="window"):
        server.authenticate(client.build_request(now - 1000 * 1000))
    good = client.build_request(now + 1)
    server.authenticate(good)
    with pytest.raises(AuthError, match="replayed"):
        server.authenticate(good)
    bad = client.build_request(now + 2)
    bad["point"][0] = str(int(bad["point"][0]) + 1)
    with pytest.raises(AuthError, match="circle"):
        server.authenticate(bad)
    # point on circle but built from a wrong secret code
    forged = client.build_request(now + 3)
    t = derive_t("00" * 16, "bob", now + 3)
    ax, by = circle_point(cred.origin, cred.radius, t)
    forged["point"] = [str(ax), str(by)]
    with pytest.raises(AuthError, match="secret code"):
        server.authenticate(forged)
    with pytest.raises(AuthError, match="unknown"):
        server.authenticate({"user_id": "nobody"})


def test_lockout_after_failures(tmp_path):
    server = AuthenticationServer(str(tmp_path), keygen=FAST, max_failures=3)
    cred = server.register("eve", "pw")
    now = int(time.time() * 1000)
    for i in range(3):
        with pytest.raises(AuthError):
            server.authenticate(SBVMClient(cred, "bad").build_request(now + i))
    with pytest.raises(AuthError, match="locked"):
        server.authenticate(SBVMClient(cred, "pw").build_request(now + 10))


def test_persistence_and_block_seal(tmp_path):
    s1 = AuthenticationServer(str(tmp_path), keygen=FAST)
    cred = s1.register("carol", "pw")
    s2 = AuthenticationServer(str(tmp_path), keygen=FAST)  # reload from disk
    assert s2.authenticate(SBVMClient(cred, "pw").build_request()).user_id == "carol"
    block = {"index": 3, "payload": {"x": 1}}
    block["sbvm_tag"] = s1.seal_block(block)
    assert s2.verify_block(block)
    block["payload"]["x"] = 2
    assert not s2.verify_block(block)
