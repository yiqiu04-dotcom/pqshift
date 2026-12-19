"""HybridVault v2 加固测试：签名校验、模式转换、gas 承诺、返回值炸弹、重入、批量、代币。"""
import pytest
from eth_account import Account
from web3 import Web3

from tests.conftest import EMPTY_PQ, ZERO32, VaultError

SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ETH = Web3.to_wei(1, "ether")
DEAD = "0x000000000000000000000000000000000000dEaD"


def expect(err, fn, *a, **kw):
    with pytest.raises(VaultError) as ei:
        fn(*a, **kw)
    assert str(ei.value) == err, str(ei.value)


# ---------- 部署 ----------
def test_constructor_modes(env, hybrid):
    assert env.mode == 0 and env.vault.functions.pqKeyHash().call() == ZERO32
    assert hybrid.mode == 1 and hybrid.vault.functions.pqKeyHash().call() == hybrid.pq().key_hash
    assert env.vault.functions.VERSION().call() == "2.1.0"


def test_constructor_rejects_zero_signer(env):
    with pytest.raises(Exception):
        env.deploy("HybridVault", "0x" + "00" * 20, ZERO32)


# ---------- ECDSA ----------
def test_ecdsa_transfer_and_replay(env):
    args = env.sign(DEAD, ETH)
    env.execute(args)
    assert env.balance(DEAD) == ETH
    assert env.vault.functions.nonce().call() == 1
    expect("BadEcdsaSignature", env.execute, args)  # nonce 已变，重放无效


def test_ecdsa_wrong_key(env):
    expect("BadEcdsaSignature", env.execute, env.sign(DEAD, ETH, ecdsa_key=Account.create()))


@pytest.mark.parametrize("mutate", ["empty", "short", "high_s", "bad_v", "flip_r"])
def test_ecdsa_malformed(env, mutate):
    args = env.sign(DEAD, ETH)
    sig = bytearray(args[4])
    if mutate == "empty":
        sig = b""
    elif mutate == "short":
        sig = bytes(sig[:64])
    elif mutate == "high_s":
        s = int.from_bytes(sig[32:64], "big")
        sig[32:64] = (SECP_N - s).to_bytes(32, "big")
        sig[64] = 55 - sig[64]  # 27<->28，数学上仍是有效签名，但必须被拒
    elif mutate == "bad_v":
        sig[64] = 29
    elif mutate == "flip_r":
        sig[0] ^= 1
    args[4] = bytes(sig)
    expect("BadEcdsaSignature", env.execute, args)


def test_signature_bound_to_params(env):
    args = env.sign(DEAD, ETH)
    for i, v in [(1, ETH * 2), (3, 100_000), (0, env.sender)]:
        tampered = list(args)
        tampered[i] = v
        expect("BadEcdsaSignature", env.execute, tampered)


def test_signature_bound_to_vault_address(env):
    other = env.deploy("HybridVault", env.admin.address, ZERO32, value=ETH * 5)
    args = env.sign(DEAD, ETH)
    with pytest.raises(Exception):
        other.functions.execute(*args).call({"from": env.sender, "gas": 3_000_000})
