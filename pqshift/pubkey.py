"""从链上交易签名还原 secp256k1 公钥。

地址只是 keccak256(公钥) 的后 20 字节；但地址一旦发出交易，签名 (v, r, s) 加上被签名的
交易原文就能用 ecrecover 算出完整公钥点 (x, y)。拿到公钥后，量子计算机可用 Shor 算法求私钥。

还原流程：
1. 取交易原始字节：优先 eth_getRawTransactionByHash；RPC 不支持时用交易字段重新序列化
2. 去掉签名，按交易类型（legacy / EIP-155 / 2930 / 1559 / 4844 / 7702）计算签名哈希
3. 用 (y_parity, r, s) 还原公钥，并校验 keccak256(公钥)[12:] == 发送方地址
"""
import os
from typing import Optional

import requests
import rlp
from eth_account._utils.legacy_transactions import serializable_unsigned_transaction_from_dict
from eth_account.typed_transactions import TypedTransaction
from eth_keys import keys
from eth_utils import keccak, to_checksum_address
from hexbytes import HexBytes
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

# 只有这些类型带 ECDSA 签名；0x7e（OP 存款）、0x6a 等 L2 系统交易没有签名
SIGNED_TYPES = {0, 1, 2, 3, 4}
CHAIN_IDS = {"bsc": 56, "eth": 1, "base": 8453, "arb": 42161}


class RecoveryError(Exception):
    pass


def _result(pk: keys.PublicKey, tx_type: int, msg_hash: bytes, v: int, r: int, s: int) -> dict:
    raw = pk.to_bytes()  # 64 字节 x||y
    y = int.from_bytes(raw[32:], "big")
    return {
        "sender": pk.to_checksum_address(),
        "public_key": "0x04" + raw.hex(),                         # 未压缩，65 字节
        "public_key_compressed": "0x" + pk.to_compressed_bytes().hex(),
        "x": "0x" + raw[:32].hex(), "y": "0x" + raw[32:].hex(), "y_parity": y & 1,
        "tx_type": tx_type, "signing_hash": "0x" + msg_hash.hex(),
        "v": v, "r": hex(r), "s": hex(s),
    }


def recover_from_raw(raw: bytes) -> dict:
    """从签名后的原始交易字节还原公钥"""
    raw = bytes(raw)
    if not raw:
        raise RecoveryError("交易数据为空")
    if raw[0] >= 0xc0:  # legacy：RLP 列表 [nonce, gasPrice, gas, to, value, data, v, r, s]
        f = rlp.decode(raw)
        v, r, s = (int.from_bytes(x, "big") for x in f[6:9])
        if v >= 35:  # EIP-155：签名哈希里带 chainId
            cid = (v - 35) // 2
            msg_hash, parity = keccak(rlp.encode(f[:6] + [cid, b"", b""])), v - 35 - 2 * cid
        elif v in (27, 28):
            msg_hash, parity = keccak(rlp.encode(f[:6])), v - 27
        else:
            raise RecoveryError(f"无法识别的 v 值：{v}")
        tx_type = 0
    elif raw[0] in SIGNED_TYPES:
        t = TypedTransaction.from_bytes(HexBytes(raw))
        parity, r, s = t.vrs()
        msg_hash, tx_type, v = t.hash(), raw[0], parity
    else:
        raise RecoveryError(f"交易类型 0x{raw[0]:02x} 没有 ECDSA 签名（L2 系统交易）")
    pk = keys.Signature(vrs=(parity, r, s)).recover_public_key_from_msg_hash(msg_hash)
    return _result(pk, tx_type, msg_hash, v, r, s)


def _int(x) -> int:
    if isinstance(x, int):
        return x
    return int(x, 16) if isinstance(x, str) else int.from_bytes(bytes(x), "big")


def _hash_from_fields(tx) -> tuple:
    """RPC 不提供原始字节时（如 Arbitrum），用交易字段重建签名哈希"""
    t = int(tx.get("type", 0) or 0)
    if t not in SIGNED_TYPES:
        raise RecoveryError(f"交易类型 0x{t:02x} 没有 ECDSA 签名（L2 系统交易）")
    d = {"nonce": tx["nonce"], "gas": tx["gas"], "to": tx.get("to") or b"",
         "value": tx["value"], "data": HexBytes(tx["input"])}
    v = int(tx["v"])
    if t == 0:
        d["gasPrice"] = tx["gasPrice"]
        if v >= 35:
            d["chainId"] = (v - 35) // 2
        parity = v - 35 - 2 * d["chainId"] if v >= 35 else v - 27
    else:
        d.update(type=t, chainId=tx["chainId"], accessList=tx.get("accessList", []))
        for k in ("gasPrice", "maxFeePerGas", "maxPriorityFeePerGas",
                  "maxFeePerBlobGas", "blobVersionedHashes", "authorizationList"):
            if tx.get(k) is not None and not (k == "gasPrice" and t >= 2):
                d[k] = tx[k]
        if "authorizationList" in d:
            d["authorizationList"] = [
                {"chainId": int(a["chainId"]), "address": a["address"], "nonce": int(a["nonce"]),
                 "yParity": int(a["yParity"]), "r": _int(a["r"]), "s": _int(a["s"])}
                for a in d["authorizationList"]]
        parity = int(tx.get("yParity", v))
    return serializable_unsigned_transaction_from_dict(d).hash(), parity, t


def recover_from_tx(w3: Web3, tx_hash: str) -> dict:
    """按交易哈希还原公钥，并校验还原出的地址等于链上记录的发送方"""
    tx = w3.eth.get_transaction(tx_hash)
    try:
        raw = w3.provider.make_request("eth_getRawTransactionByHash", [HexBytes(tx_hash).to_0x_hex()])
        raw = raw.get("result")
    except Exception:
        raw = None
    if raw:
        res = recover_from_raw(HexBytes(raw))
    else:
        msg_hash, parity, t = _hash_from_fields(tx)
        pk = keys.Signature(vrs=(parity, int.from_bytes(tx["r"], "big"),
                                 int.from_bytes(tx["s"], "big"))).recover_public_key_from_msg_hash(msg_hash)
        res = _result(pk, t, msg_hash, int(tx["v"]), int.from_bytes(tx["r"], "big"), int.from_bytes(tx["s"], "big"))
    res["tx_hash"] = HexBytes(tx_hash).to_0x_hex()
    res["block"] = tx.get("blockNumber")
    res["verified"] = res["sender"] == to_checksum_address(tx["from"])
    if not res["verified"]:
        raise RecoveryError(f"还原地址 {res['sender']} 与发送方 {tx['from']} 不一致")
    return res


def _etherscan(chain_id: int, address: str) -> Optional[str]:
    key = os.environ.get("PQSHIFT_ETHERSCAN_KEY")  # 可选；免费档不支持 BSC/Base
    if not key:
        return None
    r = requests.get("https://api.etherscan.io/v2/api", timeout=20, params={
        "chainid": chain_id, "module": "account", "action": "txlist", "address": address,
        "page": 1, "offset": 100, "sort": "asc", "apikey": key}).json()
    if not isinstance(r.get("result"), list):
        raise RecoveryError(f"Etherscan 返回：{r.get('result') or r.get('message')}")
    return next((t["hash"] for t in r["result"] if t["from"].lower() == address.lower()), None)


def _blockscout(chain_id: int, address: str) -> Optional[str]:
    host = {1: "eth.blockscout.com"}.get(chain_id)  # 其他链的 Blockscout 有 Cloudflare 拦截
    if not host:
        return None
    r = requests.get(f"https://{host}/api/v2/addresses/{address}/transactions",
                     params={"filter": "from"}, timeout=20, headers={"User-Agent": "PQShift"}).json()
    return (r.get("items") or [{}])[0].get("hash")


# 免费且支持历史状态查询的归档节点（已实测）；可用 PQSHIFT_ARCHIVE_RPC 覆盖
ARCHIVE_RPC = {56: "https://bsc-mainnet.public.blastapi.io",
               8453: "https://base-mainnet.public.blastapi.io",
               42161: "https://arbitrum-one.public.blastapi.io",
               1: "https://eth.drpc.org"}


def _bisect_nonce(chain_id: int, address: str) -> Optional[str]:
    """二分查找 nonce 从 0 变为 1 的区块，那个区块里就有该地址发出的第一笔交易。约 30 次查询"""
    rpc = os.environ.get("PQSHIFT_ARCHIVE_RPC") or ARCHIVE_RPC.get(chain_id)
    if not rpc:
        return None
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 20}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    lo, hi = 0, w3.eth.block_number
    if w3.eth.get_transaction_count(address, hi) == 0:
        return None
    while lo < hi:
        mid = (lo + hi) // 2
        if w3.eth.get_transaction_count(address, mid) >= 1:
            hi = mid
        else:
            lo = mid + 1
    for tx in w3.eth.get_block(lo, full_transactions=True).transactions:
        if tx["from"].lower() == address.lower():
            return HexBytes(tx["hash"]).to_0x_hex()
    return None  # nonce 由 EIP-7702 授权推高，本人没发交易


def _scan_blocks(w3: Web3, address: str, max_blocks: int) -> Optional[str]:
    """从最新区块往回逐块查找该地址发出的交易（本地链或刚发过交易时用）"""
    head = w3.eth.block_number
    for n in range(head, max(head - max_blocks, -1), -1):
        for tx in w3.eth.get_block(n, full_transactions=True).transactions:
            if tx["from"].lower() == address.lower():
                return HexBytes(tx["hash"]).to_0x_hex()
    return None


def find_sender_tx(w3: Web3, address: str, max_blocks: int = 20) -> Optional[str]:
    """找一笔该地址发出的交易。公共 RPC 不支持按地址查询，所以依次尝试：
    Etherscan V2（可选 key）→ Blockscout（以太坊）→ 归档节点二分 nonce（BSC/Base/Arb/ETH，免费）→ 回扫最近区块"""
    chain_id = w3.eth.chain_id
    for finder in (_etherscan, _blockscout, _bisect_nonce):
        try:
            h = finder(chain_id, address)
        except Exception:  # 某个数据源失败就换下一个
            h = None
        if h:
            return h
    return _scan_blocks(w3, address, max_blocks)


def recover_for_address(w3: Web3, address: str, tx_hash: Optional[str] = None,
                        max_blocks: int = 20) -> dict:
    address = to_checksum_address(address)
    tx_hash = tx_hash or find_sender_tx(w3, address, max_blocks)
    if not tx_hash:
        raise RecoveryError("没找到该地址发出的交易：请提供一笔交易哈希")
    res = recover_from_tx(w3, tx_hash)
    if res["sender"] != address:
        raise RecoveryError(f"交易 {tx_hash} 的发送方是 {res['sender']}，不是 {address}")
    return res
