"""内部调用的对抗性测试：gas 承诺、返回值炸弹、重入、批量、代币与 NFT。"""
import pytest
from web3 import Web3

from tests.conftest import VaultError

ETH = Web3.to_wei(1, "ether")
DEAD = "0x000000000000000000000000000000000000dEaD"


def expect(err, fn, *a, **kw):
    with pytest.raises(VaultError) as ei:
        fn(*a, **kw)
    assert str(ei.value) == err, str(ei.value)


def test_inner_revert_ecdsa_reverts_whole_tx(env):
    r = env.deploy("Reverter")
    expect("CallFailed", env.execute, env.sign(r.address, 0, r.encode_abi("boom")))
    assert env.vault.functions.nonce().call() == 0


def test_inner_revert_hybrid_rotates(hybrid):
    r = hybrid.deploy("Reverter")
    rc = hybrid.execute(hybrid.sign(r.address, ETH, r.encode_abi("boom")))
    ev = hybrid.events(rc, "InnerCallFailed")
    assert len(ev) == 1 and b"nope" in ev[0].args.reason
    assert hybrid.vault.functions.nonce().call() == 1
    assert hybrid.balance(hybrid.vault.address) == 10 * ETH  # 资金没动
    hybrid.execute(hybrid.sign(DEAD, ETH))  # 新密钥照常可用
    assert hybrid.balance(DEAD) == ETH


def test_low_outer_gas_reverts_and_signature_survives(hybrid):
    """攻击者用偏低的外层 gas 广播，只能让整笔回滚；同一签名用足 gas 重发成功"""
    args = hybrid.sign(DEAD, ETH, call_gas=1_000_000)
    expect("OutOfGas", hybrid.execute, args, gas=900_000)
    assert hybrid.vault.functions.nonce().call() == 0
    hybrid.execute(args, gas=3_000_000)
    assert hybrid.balance(DEAD) == ETH


def test_no_gas_griefing_window(hybrid):
    """逐步抬高外层 gas：要么整笔回滚（签名可重用），要么内部调用拿到完整 callGas。
    不存在"签名被消耗但内部调用因 gas 不足失败"的情况"""
    b = hybrid.deploy("GasBurner")
    args = hybrid.sign(b.address, 0, b"", call_gas=500_000)
    fn = hybrid.vault.functions.execute(*args)
    outcomes = []
    for probe in range(400_000, 1_400_000, 10_000):
        rc = hybrid.w3.eth.wait_for_transaction_receipt(
            fn.transact({"from": hybrid.sender, "gas": probe}))
        outcomes.append(rc.status)
        if rc.status == 1:
            assert hybrid.vault.functions.nonce().call() == 1
            assert len(hybrid.events(rc, "InnerCallFailed")) == 1
            assert rc.gasUsed > 500_000  # GasBurner 拿到并烧光了完整的 callGas
            break
        assert hybrid.vault.functions.nonce().call() == 0  # 回滚：签名未被消耗
    assert 0 in outcomes and outcomes[-1] == 1, outcomes


def test_return_bomb_capped(hybrid):
    bomb = hybrid.deploy("ReturnBomb", 200_000)
    rc = hybrid.execute(hybrid.sign(bomb.address, 0, b"", call_gas=2_000_000), gas=6_000_000)
    assert len(hybrid.events(rc, "Executed")) == 1


def test_revert_bomb_capped(hybrid):
    bomb = hybrid.deploy("RevertBomb")
    rc = hybrid.execute(hybrid.sign(bomb.address, 0, b"", call_gas=5_000_000), gas=8_000_000)
    ev = hybrid.events(rc, "InnerCallFailed")
    assert len(ev) == 1 and len(ev[0].args.reason) == 256


def test_reentrancy_blocked(env):
    attacker = env.deploy("Reenter")
    inner = env.sign(DEAD, ETH)  # 一笔合法签名，攻击者试图在回调里塞进去
    attacker.functions.arm(env.vault.address,
                           env.vault.encode_abi("execute", args=inner)).transact({"from": env.sender})
    outer = env.sign(attacker.address, 0, b"", call_gas=1_500_000)
    expect("CallFailed", env.execute, outer, gas=5_000_000)
    assert env.balance(DEAD) == 0


def test_batch(env):
    tok = env.deploy("Token")
    tok.functions.mint(env.vault.address, 1000).transact({"from": env.sender})
    data = env.self_call("batch", [DEAD, tok.address], [ETH, 0],
                         [b"", tok.encode_abi("transfer", args=[DEAD, 400])])
    env.execute(env.sign(env.vault.address, 0, data, call_gas=500_000))
    assert env.balance(DEAD) == ETH and tok.functions.balanceOf(DEAD).call() == 400


def test_batch_atomic(env):
    tok = env.deploy("Token")
    data = env.self_call("batch", [DEAD, tok.address], [ETH, 0],
                         [b"", tok.encode_abi("transfer", args=[DEAD, 1])])
    expect("CallFailed", env.execute, env.sign(env.vault.address, 0, data, call_gas=500_000))
    assert env.balance(DEAD) == 0


def test_batch_length_mismatch(env):
    data = env.self_call("batch", [DEAD], [ETH, 0], [b""])
    expect("CallFailed", env.execute, env.sign(env.vault.address, 0, data))


def test_nft_safe_receive_and_send(env):
    nft = env.deploy("Nft")
    nft.functions.safeMint(env.vault.address, 1).transact({"from": env.sender})
    assert nft.functions.ownerOf(1).call() == env.vault.address
    data = nft.encode_abi("transferFrom", args=[env.vault.address, DEAD, 1])
    env.execute(env.sign(nft.address, 0, data))
    assert nft.functions.ownerOf(1).call() == DEAD


def test_receive_eth(env):
    env.w3.eth.send_transaction({"from": env.sender, "to": env.vault.address, "value": ETH})
    assert env.balance(env.vault.address) == 11 * ETH
