"""本地开发链：把 eth-tester（py-evm）包装成标准 JSON-RPC，供浏览器 / ethers.js 连接。

仅用于本地开发和自动化测试：自动出块，不连任何外部网络，只监听 127.0.0.1。
用法：python -m pqshift.devnet [端口]，默认 8545。启动时打印一个预充值的测试私钥。
"""
import ast
import json
import re
import sys
import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from eth_abi import encode
from eth_account import Account
from eth_tester.exceptions import TransactionFailed
from web3 import EthereumTesterProvider, Web3

from .bep736 import install_precompiles

_SNAKE = re.compile(r"_([a-z])")
_CAMEL = re.compile(r"([A-Z])")
TX_INT_KEYS = {"value", "gas", "gas_price", "max_fee_per_gas", "max_priority_fee_per_gas", "nonce"}
TAGS = {"latest", "earliest", "pending"}
# 开发链默认私钥（公开、仅供测试，切勿在任何真实链上使用）
DEV_KEY = "0x" + "ac" * 32


def _camel(k: str) -> str:
    return _SNAKE.sub(lambda m: m.group(1).upper(), k)


def to_rpc(x, key=None):
    """把 eth-tester 的 Python 返回值转换成 JSON-RPC 格式（camelCase、十六进制）"""
    if isinstance(x, Mapping):
        out = {_camel(k): to_rpc(v, _camel(k)) for k, v in x.items()}
        if "logsBloom" in out:
            out["logsBloom"] = "0x" + "00" * 256
        if out.get("to") in ("", "0x"):  # 部署交易的 to 按标准应为 null
            out["to"] = None
        out.pop("stateRoot", None) if "transactionHash" in out else None
        if "logs" in out and "transactionHash" in out:  # 交易收据
            out.pop("stateRoot", None)
            out["logsBloom"] = "0x" + "00" * 256
        if "logIndex" in out:
            out["removed"] = False
            out.pop("type", None)
        return out
    if isinstance(x, (list, tuple)):
        return [to_rpc(v) for v in x]
    if isinstance(x, bool) or x is None:
        return x
    if isinstance(x, int):
        return hex(x)
    if isinstance(x, (bytes, bytearray)):
        return "0x" + bytes(x).hex()
    return x


def _block_id(b):
    if isinstance(b, dict):  # EIP-1898 {"blockNumber": ...}
        b = b.get("blockNumber", b.get("blockHash", "latest"))
    if b in (None, "safe", "finalized"):
        return "latest"
    return b if b in TAGS or (isinstance(b, str) and len(b) == 66) else int(b, 16)


def _tx_in(tx: dict) -> dict:
    out = {}
    for k, v in tx.items():
        k = _CAMEL.sub(lambda m: "_" + m.group(1).lower(), k)
        if k == "input":
            k = "data"
        if k in ("chain_id", "type", "access_list") or v is None:
            continue
        if k in ("from", "to"):
            v = _addr(v)
        out[k] = int(v, 16) if k in TX_INT_KEYS and isinstance(v, str) else v
    return out


def _addr(a):
    """ethers 发小写地址，web3.py 只收 checksum 地址"""
    if isinstance(a, list):
        return [_addr(x) for x in a]
    return Web3.to_checksum_address(a) if isinstance(a, str) and len(a) == 42 else a


def _revert_data(e: Exception) -> str:
    """把 eth-tester 的回滚异常还原成标准 revert data（自定义错误或 Error(string)）"""
    msg = str(e.args[0]) if e.args else ""
    body = msg.removeprefix("execution reverted").removeprefix(":").strip()
    if body.startswith(("b'", 'b"')):
        try:
            return "0x" + ast.literal_eval(body).hex()
        except (ValueError, SyntaxError):
            return "0x"
    if not body:
        return "0x"
    return "0x08c379a0" + encode(["string"], [body]).hex()


class RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


class Devnet:
    def __init__(self, fund_keys=(DEV_KEY,), bep736=True):
        # 默认模拟已激活 BEP-736 的 BSC（0x71 ML-DSA-65 / 0x72 SLH-DSA-128s）
        if bep736:
            install_precompiles()
        self.w3 = Web3(EthereumTesterProvider())
        self.lock = threading.Lock()  # py-evm 不是线程安全的
        rich = self.w3.eth.accounts[0]
        for k in fund_keys:
            self.w3.eth.send_transaction({"from": rich, "to": Account.from_key(k).address,
                                          "value": Web3.to_wei(1000, "ether")})

    def handle(self, method: str, params: list):
        with self.lock:
            try:
                return to_rpc(self._dispatch(method, params or []))
            except TransactionFailed as e:
                raise RpcError(3, str(e.args[0]) if e.args else "execution reverted",
                               _revert_data(e))

    def _dispatch(self, m, p):
        e = self.w3.eth
        simple = {"eth_chainId": lambda: e.chain_id, "net_version": lambda: str(e.chain_id),
                  "eth_blockNumber": lambda: e.block_number, "eth_gasPrice": lambda: e.gas_price,
                  "eth_maxPriorityFeePerGas": lambda: 10**9, "eth_accounts": lambda: [],
                  "web3_clientVersion": lambda: "pqshift-devnet/1.0", "eth_syncing": lambda: False}
        if m in simple:
            return simple[m]()
        if m in ("eth_getBalance", "eth_getCode", "eth_getTransactionCount"):
            fn = {"eth_getBalance": e.get_balance, "eth_getCode": e.get_code,
                  "eth_getTransactionCount": e.get_transaction_count}[m]
            return fn(_addr(p[0]), _block_id(p[1] if len(p) > 1 else None))
        if m == "eth_getStorageAt":
            return e.get_storage_at(_addr(p[0]), int(p[1], 16), _block_id(p[2] if len(p) > 2 else None))
        if m == "eth_call":
            return e.call(_tx_in(p[0]), _block_id(p[1] if len(p) > 1 else None))
        if m == "eth_estimateGas":
            return e.estimate_gas(_tx_in(p[0]))
        if m == "eth_sendRawTransaction":
            return e.send_raw_transaction(p[0])
        if m in ("eth_getBlockByNumber", "eth_getBlockByHash"):
            try:
                return e.get_block(_block_id(p[0]), bool(p[1]) if len(p) > 1 else False)
            except Exception:
                return None
        if m == "eth_getTransactionByHash":
            try:
                return e.get_transaction(p[0])
            except Exception:
                return None
        if m == "eth_getTransactionReceipt":
            try:
                return e.get_transaction_receipt(p[0])
            except Exception:
                return None
        if m == "eth_feeHistory":
            n = int(p[0], 16) if isinstance(p[0], str) else p[0]
            return e.fee_history(n, _block_id(p[1]), p[2] if len(p) > 2 else [])
        if m == "eth_getLogs":
            f = dict(p[0])
            flt = {"address": _addr(f.get("address")), "topics": f.get("topics"),
                   "fromBlock": _block_id(f.get("fromBlock", "earliest")),
                   "toBlock": _block_id(f.get("toBlock", "latest"))}
            return e.get_logs({k: v for k, v in flt.items() if v is not None})
        raise RpcError(-32601, f"method not supported: {m}")

    def rpc(self, req: dict) -> dict:
        out = {"jsonrpc": "2.0", "id": req.get("id")}
        try:
            out["result"] = self.handle(req.get("method", ""), req.get("params"))
        except RpcError as e:
            out["error"] = {"code": e.code, "message": e.message,
                            **({"data": e.data} if e.data is not None else {})}
        except Exception as e:  # 参数错误等，统一返回 JSON-RPC 错误，不让连接崩掉
            out["error"] = {"code": -32000, "message": f"{type(e).__name__}: {e}"}
        return out


def make_handler(devnet: Devnet):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body=b""):
            self.send_response(code)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send(204)

        def do_POST(self):
            n = min(int(self.headers.get("Content-Length", 0)), 4_000_000)
            try:
                req = json.loads(self.rfile.read(n))
            except ValueError:
                return self._send(400, b'{"error":"bad json"}')
            res = [devnet.rpc(r) for r in req] if isinstance(req, list) else devnet.rpc(req)
            self._send(200, json.dumps(res).encode())

        def log_message(self, *a):
            pass

    return Handler


def serve(port=8545, fund_keys=(DEV_KEY,)):
    dn = Devnet(fund_keys)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(dn))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, dn


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8545
    srv, dn = serve(port)
    print(f"PQShift devnet: http://127.0.0.1:{port}  chainId={dn.w3.eth.chain_id}")
    print(f"测试账户 {Account.from_key(DEV_KEY).address}  私钥 {DEV_KEY}（仅限本地）")
    threading.Event().wait()
