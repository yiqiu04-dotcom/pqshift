"""后量子签名与模式转换测试。"""
import pytest
from eth_account import Account
from web3 import Web3

from tests.conftest import EMPTY_PQ, ZERO32, VaultError
from pqshift.lamport import LamportKey, verify

ETH = Web3.to_wei(1, "ether")
DEAD = "0x000000000000000000000000000000000000dEaD"


def expect(err, fn, *a, **kw):
    with pytest.raises(VaultError) as ei:
        fn(*a, **kw)
    assert str(ei.value) == err, str(ei.value)


def test_lamport_python_matches_contract(env):
    k = LamportKey.derive(env.seed, 7)
    d = Web3.keccak(text="hello")
    rev, oth = k.sign(d)
    assert verify(d, rev, oth, k.key_hash)
    assert env.vault.functions.lamportKeyHash(d, rev, oth).call() == k.key_hash
    with pytest.raises(RuntimeError):
        k.sign(d)  # 一次性


def test_derive_is_deterministic():
    seed = b"\x11" * 32
    assert LamportKey.derive(seed, 3).key_hash == LamportKey.derive(seed, 3).key_hash
    assert LamportKey.derive(seed, 3).key_hash != LamportKey.derive(seed, 4).key_hash
    with pytest.raises(ValueError):
        LamportKey.derive(b"short", 0)


def test_hybrid_transfer_rotates_key(hybrid):
    rc = hybrid.execute(hybrid.sign(DEAD, ETH))
    assert hybrid.balance(DEAD) == ETH
    assert hybrid.vault.functions.pqKeyHash().call() == hybrid.pq().key_hash  # 已是第 1 把
    assert len(hybrid.events(rc, "PqKeyRotated")) == 1
    assert len(hybrid.events(rc, "Executed")) == 1


def test_hybrid_requires_both(hybrid):
    expect("BadPqSignature", hybrid.execute, hybrid.sign(DEAD, ETH, pq=False))
    expect("BadEcdsaSignature", hybrid.execute, hybrid.sign(DEAD, ETH, ecdsa_key=None))
    expect("BadEcdsaSignature", hybrid.execute, hybrid.sign(DEAD, ETH, ecdsa_key=Account.create()))


def test_hybrid_wrong_pq_key(hybrid):
    hybrid.pq_index = 5  # 用错的一次性密钥签
    args = hybrid.sign(DEAD, ETH, next_hash=hybrid.pq(9).key_hash)
    expect("BadPqSignature", hybrid.execute, args)


def test_hybrid_tampered_reveal(hybrid):
    args = hybrid.sign(DEAD, ETH)
    rev = list(args[5])
    rev[100] = b"\x01" * 32
    args[5] = rev
    expect("BadPqSignature", hybrid.execute, args)


@pytest.mark.parametrize("bad", ["zero", "same"])
def test_next_key_must_be_new(hybrid, bad):
    nh = ZERO32 if bad == "zero" else hybrid.pq().key_hash
    expect("InvalidTransition", hybrid.execute, hybrid.sign(DEAD, ETH, next_hash=nh))


def test_hybrid_replay_blocked(hybrid):
    args = hybrid.sign(DEAD, ETH)
    hybrid.execute(args)
    expect("BadEcdsaSignature", hybrid.execute, args)  # nonce 推进后 digest 不同


def test_many_rotations(hybrid):
    for _ in range(5):
        hybrid.execute(hybrid.sign(DEAD, ETH // 10))
    assert hybrid.vault.functions.nonce().call() == 5
    assert hybrid.pq_index == 5
