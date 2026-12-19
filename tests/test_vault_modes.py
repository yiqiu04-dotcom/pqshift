"""模式转换的完整状态机测试。"""
import pytest
from eth_account import Account
from web3 import Web3

from tests.conftest import ZERO32, VaultError, error_name

ETH = Web3.to_wei(1, "ether")
DEAD = "0x000000000000000000000000000000000000dEaD"


def expect(err, fn, *a, **kw):
    with pytest.raises(VaultError) as ei:
        fn(*a, **kw)
    assert str(ei.value) == err, str(ei.value)


def enable(env):
    """ECDSA → HYBRID，登记当前序号的密钥"""
    data = env.self_call("enableHybrid", env.pq().key_hash)
    env.execute(env.sign(env.vault.address, 0, data))
    assert env.mode == 1


def test_admin_functions_only_self(env):
    for fn, args in [("enableHybrid", [b"\x01" * 32]), ("rollbackToEcdsa", []),
                     ("finalizePqOnly", []), ("setEcdsaSigner", [DEAD]),
                     ("batch", [[], [], []])]:
        with pytest.raises(Exception) as ei:
            getattr(env.vault.functions, fn)(*args).call({"from": env.sender})
        assert error_name(ei.value) == "OnlySelf", fn


def test_full_lifecycle(env):
    enable(env)
    env.execute(env.sign(DEAD, ETH))
    env.execute(env.sign(env.vault.address, 0, env.self_call("rollbackToEcdsa")))
    assert env.mode == 0 and env.vault.functions.pqKeyHash().call() == ZERO32
    env.pq_index += 1  # 换一把全新的密钥重新启用
    enable(env)
    env.execute(env.sign(env.vault.address, 0, env.self_call("finalizePqOnly")))
    assert env.mode == 2
    assert env.vault.functions.ecdsaSigner().call() == "0x" + "00" * 20
    # 仅后量子：不带 ECDSA 也能转账；带上旧 ECDSA 但缺后量子则被拒
    env.execute(env.sign(DEAD, ETH, ecdsa_key=None))
    expect("BadPqSignature", env.execute, env.sign(DEAD, ETH, pq=False))
    assert env.balance(DEAD) == 2 * ETH


def test_enable_hybrid_zero_key_fails(env):
    data = env.self_call("enableHybrid", ZERO32)
    expect("CallFailed", env.execute, env.sign(env.vault.address, 0, data))
    assert env.mode == 0


def test_finalize_from_ecdsa_fails(env):
    data = env.self_call("finalizePqOnly")
    expect("CallFailed", env.execute, env.sign(env.vault.address, 0, data))


def test_pq_only_cannot_set_signer_or_rollback(hybrid):
    hybrid.execute(hybrid.sign(hybrid.vault.address, 0, hybrid.self_call("finalizePqOnly")))
    for data in [hybrid.self_call("setEcdsaSigner", DEAD), hybrid.self_call("rollbackToEcdsa"),
                 hybrid.self_call("enableHybrid", b"\x05" * 32)]:
        rc = hybrid.execute(hybrid.sign(hybrid.vault.address, 0, data, ecdsa_key=None))
        assert len(hybrid.events(rc, "InnerCallFailed")) == 1  # 失败但密钥已轮换
    assert hybrid.mode == 2
    assert hybrid.vault.functions.pqKeyHash().call() == hybrid.pq().key_hash


def test_set_ecdsa_signer(env):
    new = Account.create()
    env.execute(env.sign(env.vault.address, 0, env.self_call("setEcdsaSigner", new.address)))
    expect("BadEcdsaSignature", env.execute, env.sign(DEAD, ETH))
    env.execute(env.sign(DEAD, ETH, ecdsa_key=new))
    data = env.self_call("setEcdsaSigner", "0x" + "00" * 20)
    expect("CallFailed", env.execute, env.sign(env.vault.address, 0, data, ecdsa_key=new))
