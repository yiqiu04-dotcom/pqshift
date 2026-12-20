"""BEP-736 原生后量子签名：预编译行为、Lamport -> ML-DSA / SLH-DSA 迁移、无预编译链的回退。"""
from types import SimpleNamespace

import pytest
from eth_account import Account
from web3 import Web3

from pqshift import bep736
from pqshift.bep736 import MLDSA65, SLHDSA128S, LAMPORT, NativeKey
from tests.conftest import ZERO32, Env, VaultError

BOB = Web3.to_checksum_address("0x" + "b0" * 20)
ETH = Web3.to_wei(1, "ether")


def _switch(env: Env, alg, key: NativeKey):
    """在混合 / 仅后量子模式下，用当前 Lamport 签名把金库切到原生算法"""
    return env.execute(env.sign(env.vault.address, data=env.self_call("setPqKey", *env.pop_args(alg, key))))


# ---------- 预编译本身 ----------

@pytest.mark.parametrize("alg,addr", [(MLDSA65, bep736.MLDSA65_ADDR), (SLHDSA128S, bep736.SLHDSA128S_ADDR)])
def test_precompile_contract(pqc_chain, artifacts, alg, addr):
    env = Env(artifacts)
    key = env.native(alg)
    msg = bytes(range(32))
    sig = key.sign(msg)
    to = Web3.to_checksum_address(addr)
    call = lambda data: bytes(env.w3.eth.call({"to": to, "data": data}))
    assert call(key.public_key + msg + sig) == (1).to_bytes(32, "big")
    bad = bytearray(sig); bad[100] ^= 1
    assert call(key.public_key + msg + bytes(bad)) == ZERO32           # 签名被篡改
    assert call(key.public_key + b"\x01" * 32 + sig) == ZERO32        # 消息不同
    assert call(key.public_key + msg + sig[:-1]) == ZERO32            # 长度不对
    assert call(b"") == ZERO32                                        # 空输入也返回 32 字节 0
    # 固定 gas：直接调用预编译实现（交易层的 gas 被 EIP-7623 calldata 下限掩盖，测不准）
    used = []
    comp = SimpleNamespace(msg=SimpleNamespace(data_as_bytes=key.public_key + msg + sig), output=b"",
                           consume_gas=lambda g, reason: used.append(g))
    bep736.PRECOMPILES[addr](comp)
    assert used == [bep736.MLDSA65_GAS if alg == MLDSA65 else bep736.SLHDSA128S_GAS]
    assert comp.output == (1).to_bytes(32, "big")


def test_pqc_available(artifacts, pqc_chain):
    env = Env(artifacts)
    f = env.vault.functions.pqcAvailable
    assert f(LAMPORT).call() and f(MLDSA65).call() and f(SLHDSA128S).call()
    bep736.uninstall_precompiles()
    assert f(LAMPORT).call() and not f(MLDSA65).call() and not f(SLHDSA128S).call()


# ---------- 迁移到 ML-DSA-65 ----------

def test_migrate_lamport_to_mldsa(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    key = env.native(MLDSA65)
    rc = _switch(env, MLDSA65, key)
    (ev,) = env.events(rc, "PqAlgorithmChanged")
    assert (ev.args["from"], ev.args["to"], ev.args.keyHash) == (LAMPORT, MLDSA65, key.key_hash)
    assert env.vault.functions.pqAlgorithm().call() == MLDSA65
    assert env.vault.functions.pqKeyHash().call() == key.key_hash

    # 同一把 ML-DSA 密钥可连续签多笔
    for _ in range(3):
        env.execute_native(env.sign_native(key, BOB, ETH))
    assert env.balance(BOB) == 3 * ETH
    assert env.vault.functions.pqKeyHash().call() == key.key_hash

    # 旧的 Lamport execute 入口已关闭
    with pytest.raises(VaultError, match="WrongAlgorithm"):
        env.execute(env.sign(BOB, ETH))


def test_mldsa_rejections(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    key = env.native(MLDSA65)
    other = env.native(MLDSA65, 1)
    _switch(env, MLDSA65, key)
    cases = {
        "公钥与登记的哈希不符": env.sign_native(other, BOB, ETH),
        "ECDSA 签名人不对": env.sign_native(key, BOB, ETH, ecdsa_key=Account.create()),
        "缺 ECDSA 签名": env.sign_native(key, BOB, ETH, ecdsa_key=None),
    }
    args = env.sign_native(key, BOB, ETH)
    tampered = bytearray(args[6]); tampered[7] ^= 0xFF
    cases["签名被篡改"] = args[:6] + [bytes(tampered), args[7]]
    cases["签名被截断"] = args[:6] + [args[6][:-1], args[7]]
    cases["金额被改"] = [args[0], 2 * ETH] + args[2:]
    # 金额被改 -> 摘要变了，混合模式下先过 ECDSA，所以由 ECDSA 拦下
    expect = {"ECDSA 签名人不对": "BadEcdsaSignature", "缺 ECDSA 签名": "BadEcdsaSignature",
              "金额被改": "BadEcdsaSignature"}
    for name, a in cases.items():
        with pytest.raises(VaultError, match=expect.get(name, "BadPqSignature")):
            env.execute_native(a)
    env.execute_native(args)
    with pytest.raises(VaultError, match="BadEcdsaSignature"):   # 重放：nonce 已变，摘要不同
        env.execute_native(args)
    assert env.balance(BOB) == ETH


def test_execute_native_requires_native_alg(artifacts, pqc_chain):
    env = Env(artifacts)                                     # 仅 ECDSA
    key = env.native(MLDSA65)
    with pytest.raises(VaultError, match="WrongAlgorithm"):
        env.execute_native(env.sign_native(key, BOB, ETH))
    hy = Env(artifacts, hybrid=True)                         # 混合 + Lamport
    with pytest.raises(VaultError, match="WrongAlgorithm"):
        hy.execute_native(hy.sign_native(key, BOB, ETH))


def test_mldsa_rotation_and_pq_only(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    k0, k1 = env.native(MLDSA65, 0), env.native(MLDSA65, 1)
    _switch(env, MLDSA65, k0)
    # 直接承诺下一把哈希不再允许（写错就锁死），轮换必须走带持有证明的 setPqKey
    with pytest.raises(VaultError, match="InvalidTransition"):
        env.execute_native(env.sign_native(k0, BOB, ETH, next_hash=k1.key_hash))
    rc = env.execute_native(env.sign_native(k0, env.vault.address,
                                            data=env.self_call("setPqKey", *env.pop_args(MLDSA65, k1))))
    assert env.events(rc, "PqAlgorithmChanged")[0].args.keyHash == k1.key_hash
    with pytest.raises(VaultError, match="BadPqSignature"):
        env.execute_native(env.sign_native(k0, BOB, ETH))
    env.execute_native(env.sign_native(k1, env.vault.address, data=env.self_call("finalizePqOnly")))
    assert env.mode == 2
    env.execute_native(env.sign_native(k1, BOB, ETH, ecdsa_key=None))   # 仅后量子：无需 ECDSA
    assert env.balance(BOB) == ETH


def test_switch_requires_proof_of_possession(artifacts, pqc_chain):
    """登记原生公钥必须附带该密钥的签名，写错哈希 / 错公钥 / 错证明都不生效，金库不会被锁死"""
    env = Env(artifacts, hybrid=True)
    key, other = env.native(MLDSA65, 0), env.native(MLDSA65, 1)
    good = env.pop_args(MLDSA65, key)
    bad_cases = [
        [MLDSA65, b"\x11" * 32, key.public_key, good[3]],          # 哈希写错
        [MLDSA65, key.key_hash, other.public_key, good[3]],        # 公钥不符
        [MLDSA65, key.key_hash, key.public_key, other.sign(env.vault.functions.popDigest(
            MLDSA65, key.key_hash).call())],                         # 证明不是这把密钥签的
        [MLDSA65, key.key_hash, b"", b""],                          # 缺证明
    ]
    for a in bad_cases:
        rc = env.execute(env.sign(env.vault.address, data=env.self_call("setPqKey", *a)))
        (ev,) = env.events(rc, "InnerCallFailed")
        assert bytes(Web3.keccak(text="BadPqSignature()")[:4]) in bytes(ev.args.reason)
        assert env.vault.functions.pqAlgorithm().call() == LAMPORT
    env.execute(env.sign(env.vault.address, data=env.self_call("setPqKey", *good)))
    assert env.vault.functions.pqAlgorithm().call() == MLDSA65


def test_enable_hybrid_with_mldsa(artifacts, pqc_chain):
    env = Env(artifacts)
    key = env.native(MLDSA65)
    env.execute(env.sign(env.vault.address, data=env.self_call("enableHybridWith", *env.pop_args(MLDSA65, key))))
    assert env.mode == 1 and env.vault.functions.pqAlgorithm().call() == MLDSA65
    env.execute_native(env.sign_native(key, BOB, ETH))
    assert env.balance(BOB) == ETH


def test_inner_call_failure_still_advances_nonce(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    key = env.native(MLDSA65)
    _switch(env, MLDSA65, key)
    reverter = env.deploy("Reverter")
    data = reverter.encode_abi("boom", args=[])
    n = env.vault.functions.nonce().call()
    rc = env.execute_native(env.sign_native(key, reverter.address, data=data))
    assert env.events(rc, "InnerCallFailed") and env.vault.functions.nonce().call() == n + 1


def test_gas_mldsa_vs_lamport(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    lamport_gas = env.execute(env.sign(BOB, ETH)).gasUsed
    key = env.native(MLDSA65)
    _switch(env, MLDSA65, key)
    native_gas = env.execute_native(env.sign_native(key, BOB, ETH)).gasUsed
    print(f"\nLamport execute: {lamport_gas} gas, ML-DSA-65 executeNative: {native_gas} gas")
    assert native_gas < 250_000 and native_gas < lamport_gas / 2


# ---------- SLH-DSA-SHA2-128s（签名较慢，只跑一条完整路径） ----------

def test_migrate_to_slhdsa(artifacts, pqc_chain):
    env = Env(artifacts, hybrid=True)
    key = env.native(SLHDSA128S)
    assert len(key.public_key) == 32
    _switch(env, SLHDSA128S, key)
    args = env.sign_native(key, BOB, ETH)
    assert len(args[6]) == bep736.SLHDSA128S_SIG
    bad = bytearray(args[6]); bad[-1] ^= 1
    with pytest.raises(VaultError, match="BadPqSignature"):
        env.execute_native(args[:6] + [bytes(bad), args[7]])
    rc = env.execute_native(args)
    print(f"\nSLH-DSA-128s executeNative: {rc.gasUsed} gas")
    assert env.balance(BOB) == ETH


# ---------- 没有 BEP-736 的链：回退到 Lamport ----------

def test_legacy_chain_falls_back_to_lamport(artifacts, legacy_chain):
    env = Env(artifacts, hybrid=True)
    key = env.native(MLDSA65)
    rc = _switch(env, MLDSA65, key)
    # 签名已公开，所以内部失败不回滚：nonce 与 Lamport 密钥照常推进，算法不变
    (ev,) = env.events(rc, "InnerCallFailed")
    assert bytes(Web3.keccak(text="PrecompileUnavailable()")[:4]) in bytes(ev.args.reason)
    assert env.vault.functions.pqAlgorithm().call() == LAMPORT
    env.execute(env.sign(BOB, ETH))                         # Lamport 继续可用
    assert env.balance(BOB) == ETH
    with pytest.raises(VaultError, match="WrongAlgorithm"):
        env.execute_native(env.sign_native(key, BOB, ETH))


def test_legacy_chain_enable_hybrid_with_native_reverts(artifacts, legacy_chain):
    env = Env(artifacts)
    key = env.native(SLHDSA128S)
    # 仅 ECDSA 模式下内部失败整笔回滚，错误被包在 CallFailed 里
    with pytest.raises(VaultError, match="CallFailed"):
        env.execute(env.sign(env.vault.address,
                             data=env.self_call("enableHybridWith", SLHDSA128S, key.key_hash, key.public_key,
                                                b"\x00" * bep736.SLHDSA128S_SIG)))
    assert env.mode == 0
