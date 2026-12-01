import os

import pytest

from dfa_aokge.mhe import MHE, Ciphertext, MHEError


@pytest.fixture(scope="module")
def mhe():
    return MHE(bits=1536, message_bound=1 << 20)


def test_single_key_roundtrip(mhe):
    kp = mhe.keygen("a")
    for m in (0, 1, 12345, (1 << 20) - 1):
        assert mhe.decrypt(mhe.encrypt(m, {"a": kp.pk}), {"a": kp}) == m
    with pytest.raises(MHEError):
        mhe.encrypt(1 << 20, {"a": kp.pk})


def test_semantic_security_and_serialisation(mhe):
    kp = mhe.keygen("a")
    c1, c2 = mhe.encrypt(5, {"a": kp.pk}), mhe.encrypt(5, {"a": kp.pk})
    assert c1.c0 != c2.c0
    assert Ciphertext.from_dict(c1.to_dict()) == c1


def test_multikey_eval_and_joint_decryption(mhe):
    ka, kb, kc = mhe.keygen("a"), mhe.keygen("b", seed=b"seed"), mhe.keygen("c")
    ca = mhe.encrypt(100, {"a": ka.pk})
    cb = mhe.encrypt(23, {"b": kb.pk})
    cab = mhe.encrypt(7, {"a": ka.pk, "b": kb.pk})
    total = mhe.add(mhe.add(ca, cb), mhe.scalar_mul(cab, 3))
    assert total.references == ("a", "b")
    assert mhe.decrypt(total, {"a": ka, "b": kb}) == 100 + 23 + 21
    with pytest.raises(MHEError, match="missing"):
        mhe.decrypt(total, {"a": ka})
    # wrong key for b decrypts to garbage -> dlog fails
    with pytest.raises(MHEError):
        mhe.decrypt(total, {"a": ka, "b": kc.__class__("b", kc.sk, kc.pk)})
    shares = {"a": mhe.partial_decrypt(total, ka), "b": mhe.partial_decrypt(total, kb)}
    assert mhe.combine(total, shares) == 144


def test_deterministic_seeded_keygen(mhe):
    assert mhe.keygen("x", seed=b"s").sk == mhe.keygen("x", seed=b"s").sk
    assert mhe.keygen("x", seed=b"s").sk != mhe.keygen("y", seed=b"s").sk


def test_key_wrapping(mhe):
    ka, kb = mhe.keygen("a"), mhe.keygen("b")
    key = os.urandom(32)
    wrapped = mhe.wrap_key(key, {"a": ka.pk, "b": kb.pk})
    assert len(wrapped) == 16
    assert mhe.unwrap_key(wrapped, {"a": ka, "b": kb}) == key
    shares = [{"a": mhe.partial_decrypt(ct, ka), "b": mhe.partial_decrypt(ct, kb)} for ct in wrapped]
    assert mhe.unwrap_key_with_shares(wrapped, shares) == key
