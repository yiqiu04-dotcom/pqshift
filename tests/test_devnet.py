"""开发链 JSON-RPC 兼容性：用标准 HTTPProvider 走签名交易、部署、自定义错误解码。"""
import os

import pytest
from eth_account import Account
from web3 import HTTPProvider, Web3
from web3.exceptions import ContractCustomError

from pqshift.devnet import DEV_KEY, serve
from pqshift.migration import compile_vault


@pytest.fixture(scope="module")
def rpc():
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"  # 绕过系统代理，否则本地请求会 502
    srv, _ = serve(0)
    yield Web3(HTTPProvider(f"http://127.0.0.1:{srv.server_address[1]}"))
    srv.shutdown()


def send(w3, acct, tx):
    tx = {**tx, "from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address, "pending"),
          "chainId": w3.eth.chain_id, "gasPrice": w3.eth.gas_price}
    tx["gas"] = w3.eth.estimate_gas(tx) * 2
    h = w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
    return w3.eth.wait_for_transaction_receipt(h, timeout=10)


def test_rpc_roundtrip(rpc):
    acct = Account.from_key(DEV_KEY)
    assert rpc.eth.get_balance(acct.address) == Web3.to_wei(1000, "ether")
    abi, bytecode = compile_vault()
    tx = rpc.eth.contract(abi=abi, bytecode=bytecode).constructor(acct.address, b"\0" * 32) \
        .build_transaction({"from": acct.address, "gas": 5_000_000, "gasPrice": rpc.eth.gas_price})
    rc = send(rpc, acct, {k: tx[k] for k in ("data",)})
    assert rc.status == 1 and rc.contractAddress
    v = rpc.eth.contract(address=rc.contractAddress, abi=abi)
    assert v.functions.VERSION().call() == "2.1.0"
    send(rpc, acct, {"to": v.address, "value": 10**18})
    assert rpc.eth.get_balance(v.address) == 10**18
    # 自定义错误应以标准 revert data 返回，可被客户端解码
    with pytest.raises(ContractCustomError) as ei:
        v.functions.finalizePqOnly().call({"from": acct.address})
    assert ei.value.data == "0x" + Web3.keccak(text="OnlySelf()")[:4].hex().removeprefix("0x")
    logs = rpc.eth.get_logs({"fromBlock": 0, "address": v.address})
    assert isinstance(logs, list)
