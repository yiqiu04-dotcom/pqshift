"""离线测试：用已知私钥签各类交易，确认还原出的公钥与私钥推出的公钥一致"""
import pytest
from eth_account import Account
from hexbytes import HexBytes

from pqshift.pubkey import RecoveryError, _hash_from_fields, recover_from_raw

KEY = "0x" + "11" * 32
ACCT = Account.from_key(KEY)
EXPECTED = "0x04" + ACCT._key_obj.public_key.to_bytes().hex()
BASE = {"nonce": 3, "gas": 21000, "to": "0x" + "22" * 20, "value": 10**15, "data": b""}

CASES = {
    "eip155": {**BASE, "gasPrice": 10**9, "chainId": 56},
    "eip2930": {**BASE, "type": 1, "gasPrice": 10**9, "chainId": 56, "accessList": []},
    "eip1559": {**BASE, "type": 2, "maxFeePerGas": 2 * 10**9, "maxPriorityFeePerGas": 10**9, "chainId": 1},
}


@pytest.mark.parametrize("name", CASES)
def test_recover_from_raw(name):
    signed = ACCT.sign_transaction(CASES[name])
    r = recover_from_raw(signed.raw_transaction)
    assert r["public_key"] == EXPECTED
    assert r["sender"] == ACCT.address
    assert len(bytes.fromhex(r["public_key"][2:])) == 65


def test_pre_eip155_legacy():
    signed = ACCT.sign_transaction({**BASE, "gasPrice": 10**9})  # 无 chainId，v=27/28
    r = recover_from_raw(signed.raw_transaction)
    assert r["v"] in (27, 28) and r["public_key"] == EXPECTED


def test_rpc_fields_path_matches_raw():
    """模拟 RPC 返回的交易字段（Arbitrum 等不给原始字节的情况）"""
    d = CASES["eip1559"]
    signed = ACCT.sign_transaction(d)
    raw = recover_from_raw(signed.raw_transaction)
    tx = {**d, "input": HexBytes(b""), "v": signed.v, "yParity": signed.v}
    msg_hash, parity, t = _hash_from_fields(tx)
    assert "0x" + msg_hash.hex() == raw["signing_hash"] and t == 2


def test_l2_system_tx_rejected():
    with pytest.raises(RecoveryError):
        recover_from_raw(b"\x7e" + b"\x00" * 10)
