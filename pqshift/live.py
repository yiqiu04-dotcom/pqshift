"""真实链上的 HybridVault 操作：部署、存入、转出、模式切换。

密钥管理：
- ECDSA 私钥：只从环境变量 PQSHIFT_PRIVATE_KEY 读取，不落盘。
- 后量子种子：~/.pqshift/<chainId>-<vault>.seed（权限 600），第 i 把 Lamport 密钥由种子派生。
- 一次性密钥保护：签名后、广播前先把已签交易写入 state；未上链则只重发同一笔，绝不用同一把密钥签第二条消息。
"""
import json
import os
import secrets
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from .lamport import LamportKey
from .migration import compile_vault, MODES

HOME = Path(os.environ.get("PQSHIFT_HOME", Path.home() / ".pqshift"))
ZERO32 = b"\x00" * 32
ERC20_ABI = [{"name": "transfer", "type": "function", "stateMutability": "nonpayable",
              "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "uint256"}],
              "outputs": [{"type": "bool"}]},
             {"name": "decimals", "type": "function", "stateMutability": "view", "inputs": [],
              "outputs": [{"type": "uint8"}]}]


def _write_private(path: Path, data: str):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class LiveVault:
    def __init__(self, w3: Web3, account, vault_address=None):
        self.w3 = w3
        self.acct = account
        self.chain_id = w3.eth.chain_id
        self.abi, self.bytecode = compile_vault()
        self.vault = None
        if vault_address:
            self.vault = w3.eth.contract(address=Web3.to_checksum_address(vault_address), abi=self.abi)

    # ---------- 本地状态 ----------
    def _base(self):
        return HOME / f"{self.chain_id}-{self.vault.address}"

    def seed(self) -> bytes:
        return bytes.fromhex(self._base().with_suffix(".seed").read_text().strip())

    def load_state(self) -> dict:
        p = self._base().with_suffix(".json")
        return json.loads(p.read_text()) if p.exists() else {"pending": None}

    def save_state(self, st: dict):
        _write_private(self._base().with_suffix(".json"), json.dumps(st, indent=2))

    def current_pq_index(self) -> int:
        """在链上 pqKeyHash 与种子派生的密钥之间找到对应序号"""
        onchain = bytes(self.vault.functions.pqKeyHash().call())
        if onchain == ZERO32:
            return -1
        hint = self.load_state().get("index", 0)
        seed = self.seed()
        # 先查提示附近，再从头扫描（每把密钥派生约 1ms，扫 1 万把也只要几秒）
        for i in list(range(hint, hint + 5)) + list(range(0, 10_000)):
            if LamportKey.derive(seed, i).key_hash == onchain:
                return i
        raise RuntimeError("链上的后量子公钥与本地种子不匹配，请确认种子文件")

    # ---------- 读 ----------
    def info(self) -> dict:
        f = self.vault.functions
        return {"vault": self.vault.address, "chain_id": self.chain_id,
                "mode": MODES[f.mode().call()], "ecdsa_signer": f.ecdsaSigner().call(),
                "pq_key_hash": "0x" + bytes(f.pqKeyHash().call()).hex(), "nonce": f.nonce().call(),
                "balance": float(Web3.from_wei(self.w3.eth.get_balance(self.vault.address), "ether")),
                "pending": bool(self.load_state().get("pending"))}

    # ---------- 交易 ----------
    def _send(self, tx: dict, confirm) -> dict:
        # BNB Chain 用 legacy gasPrice；去掉 build_transaction 可能填入的 1559 字段
        tx = {k: v for k, v in tx.items() if k in ("from", "to", "value", "data")}
        tx.setdefault("from", self.acct.address)
        tx["nonce"] = self.w3.eth.get_transaction_count(self.acct.address, "pending")
        tx["chainId"] = self.chain_id
        tx["gasPrice"] = self.w3.eth.gas_price
        tx["gas"] = int(self.w3.eth.estimate_gas(tx) * 1.2)
        cost = Web3.from_wei(tx["gas"] * tx["gasPrice"], "ether")
        if not confirm(f"gas 上限 {tx['gas']:,}，最多花费 {cost:.6f} 原生币"):
            raise SystemExit("已取消")
        signed = self.acct.sign_transaction(tx)
        return signed

    def _wait(self, signed):
        h = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        print(f"  已广播：{h.hex()}")
        rc = self.w3.eth.wait_for_transaction_receipt(h, timeout=180)
        if rc.status != 1:
            raise RuntimeError(f"交易失败：{h.hex()}")
        return rc

    def deploy(self, confirm) -> str:
        """部署金库：ECDSA 签名人 = 当前账户，并生成后量子种子"""
        factory = self.w3.eth.contract(abi=self.abi, bytecode=self.bytecode)
        tx = factory.constructor(self.acct.address, ZERO32).build_transaction({"from": self.acct.address})
        rc = self._wait(self._send(tx, confirm))
        self.vault = self.w3.eth.contract(address=rc.contractAddress, abi=self.abi)
        seed_path = self._base().with_suffix(".seed")
        if not seed_path.exists():
            _write_private(seed_path, secrets.token_bytes(32).hex())
        self.save_state({"pending": None, "index": 0})
        return rc.contractAddress

    def deposit(self, amount_wei: int, confirm):
        tx = {"to": self.vault.address, "value": amount_wei, "from": self.acct.address}
        return self._wait(self._send(tx, confirm))

    def self_call(self, fn_name, *args) -> bytes:
        return bytes.fromhex(self.vault.encode_abi(fn_name, args=list(args))[2:])

    def erc20_transfer_data(self, to: str, amount: int) -> bytes:
        c = self.w3.eth.contract(abi=ERC20_ABI)
        return bytes.fromhex(c.encode_abi("transfer", args=[Web3.to_checksum_address(to), amount])[2:])

    def next_unused_index(self, st) -> int:
        """序号单调递增：取本地记录和链上当前序号的最大值 +1。
        即使本地状态文件丢失，也不会回到用过的旧序号。"""
        used = st.get("used", [])
        return max(used + [st.get("registered", -1), self.current_pq_index()]) + 1

    def _precheck_inner(self, to, value, data) -> int:
        """签名前以金库身份模拟内部调用，避免一次性密钥签了一笔注定失败的交易。
        返回要写进签名的内部调用 gas 预算（估算值 × 1.5 + 余量）。"""
        est = self.w3.eth.estimate_gas({"from": self.vault.address, "to": Web3.to_checksum_address(to),
                                        "value": value, "data": "0x" + data.hex()})
        return max(int(est * 1.5) + 30_000, 60_000)

    def resume_pending(self, confirm):
        """处理上次未确认的交易：已上链则清除；否则用同一份 calldata 重发"""
        st = self.load_state()
        p = st.get("pending")
        if not p:
            return None
        if self.vault.functions.nonce().call() > p["vault_nonce"]:
            st["pending"] = None
            if p.get("next_index") is not None:
                st["registered"] = st["index"] = p["next_index"]
            self.save_state(st)
            print("  上次的交易已上链，状态已同步")
            return None
        print("  发现未确认的交易，重发同一笔（不会重新签名）")
        tx = {"to": self.vault.address, "data": p["calldata"], "from": self.acct.address}
        rc = self._wait(self._send(tx, confirm))
        st["pending"] = None
        if p.get("next_index") is not None:
            st["registered"] = st["index"] = p["next_index"]
        self.save_state(st)
        failed = self.vault.events.InnerCallFailed().process_receipt(rc)
        if failed:
            # 交易上链、密钥已轮换，但转账/调用本身没成功，资金仍在金库
            print(f"  注意：内部调用失败，资金未转出（nonce {failed[0].args.nonce}），密钥已正常轮换")
            rc = dict(rc, inner_failed=True)
        return rc

    def execute(self, to: str, value: int, data: bytes, confirm, register_index=None):
        """按当前模式签名并执行一笔金库交易。register_index：本笔会登记的后量子密钥序号（enableHybrid 用）"""
        if self.load_state().get("pending"):
            raise RuntimeError("有未确认的交易，请先运行 resume")
        mode = MODES[self.vault.functions.mode().call()]
        to = Web3.to_checksum_address(to)
        call_gas = self._precheck_inner(to, value, data)
        if not confirm(f"当前模式 {mode}，即将签名（签名后只能广播这一笔）"):
            raise SystemExit("已取消，未签名")
        st = self.load_state()
        cur_idx = next_idx = None
        next_hash = ZERO32
        if mode != "ECDSA_ONLY":
            cur_idx = self.current_pq_index()
            if cur_idx in st.get("used", []):
                raise RuntimeError(f"后量子密钥 #{cur_idx} 已签过名，拒绝重复使用")
            next_idx = self.next_unused_index(st)
            next_hash = LamportKey.derive(self.seed(), next_idx).key_hash
        d = bytes(self.vault.functions.digest(to, value, data, call_gas, next_hash).call())
        sig = b""
        if mode != "PQ_ONLY":
            sig = bytes(self.acct.sign_message(encode_defunct(primitive=d)).signature)
        revealed = other = [ZERO32] * 256
        if cur_idx is not None:
            revealed, other = LamportKey.derive(self.seed(), cur_idx).sign(d)
            # 本地校验，不把签名发给 RPC 模拟（避免同一把密钥的签名外泄后又改签别的消息）
            from .lamport import verify
            if not verify(d, revealed, other, bytes(self.vault.functions.pqKeyHash().call())):
                raise RuntimeError("后量子签名本地校验失败")
        else:
            # 仅 ECDSA 模式没有一次性密钥，可以放心先在链上模拟
            self.vault.functions.execute(to, value, data, call_gas, sig, revealed, other, next_hash) \
                .call({"from": self.acct.address})
        calldata = self.vault.encode_abi("execute", args=[to, value, data, call_gas, sig, revealed, other, next_hash])
        reg = next_idx if next_idx is not None else register_index
        return self._commit(calldata, cur_idx, reg, confirm)

    def _commit(self, calldata, cur_idx, reg, confirm):
        """先把已签交易落盘，再估 gas 和广播；之后只能重发这一笔"""
        st = self.load_state()
        if cur_idx is not None:
            st.setdefault("used", []).append(cur_idx)
        st["pending"] = {"calldata": calldata, "vault_nonce": self.vault.functions.nonce().call(),
                         "next_index": reg}
        self.save_state(st)
        return self.resume_pending(confirm)

    def token_decimals(self, token: str) -> int:
        return self.w3.eth.contract(address=Web3.to_checksum_address(token), abi=ERC20_ABI) \
            .functions.decimals().call()
