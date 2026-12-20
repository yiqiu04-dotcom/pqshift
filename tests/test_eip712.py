"""v2.2：摘要是标准 EIP-712，钱包 eth_signTypedData_v4 签出来的签名合约能直接验；签名人变更有事件。"""
from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from tests.conftest import ZERO32

BOB = Web3.to_checksum_address("0x" + "b0" * 20)


def typed(env, to, value, data, call_gas, next_hash):
    return {
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                             {"name": "chainId", "type": "uint256"},
                             {"name": "verifyingContract", "type": "address"}],
            "Execute": [{"name": "to", "type": "address"}, {"name": "value", "type": "uint256"},
                        {"name": "data", "type": "bytes"}, {"name": "callGas", "type": "uint256"},
                        {"name": "nonce", "type": "uint256"}, {"name": "nextPqKeyHash", "type": "bytes32"}],
        },
        "primaryType": "Execute",
        "domain": {"name": "PQShift HybridVault", "version": "2", "chainId": env.w3.eth.chain_id,
                   "verifyingContract": env.vault.address},
        "message": {"to": to, "value": value, "data": data, "callGas": call_gas,
                    "nonce": env.vault.functions.nonce().call(), "nextPqKeyHash": next_hash},
    }


def test_digest_is_eip712(env):
    data = b"\x12\x34"
    msg = encode_typed_data(full_message=typed(env, BOB, 7, data, 90_000, ZERO32))
    signed = Account.sign_message(msg, env.admin.key)
    assert env.vault.functions.digest(BOB, 7, data, 90_000, ZERO32).call() == signed.message_hash
    # 钱包签的 typed data 能直接用于 execute
    env.execute([BOB, 7, data, 90_000, signed.signature, [ZERO32] * 256, [ZERO32] * 256, ZERO32])
    assert env.balance(BOB) == 7


def test_ecdsa_signer_changed_event(env):
    new = Account.create().address
    rc = env.execute(env.sign(env.vault.address, data=env.self_call("setEcdsaSigner", new)))
    (ev,) = env.events(rc, "EcdsaSignerChanged")
    assert (ev.args.oldSigner, ev.args.newSigner) == (env.admin.address, new)
