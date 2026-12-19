"""在本地 EVM（eth-tester / py-evm）上演示金库从 ECDSA 迁移到后量子签名的全过程。"""
from pathlib import Path

import solcx
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3, EthereumTesterProvider

from .lamport import LamportKey

ROOT = Path(__file__).resolve().parent.parent
SOLC_VERSION = "0.8.24"
MODES = ["ECDSA_ONLY", "HYBRID", "PQ_ONLY"]
ZERO32 = [b"\x00" * 32] * 256
CALL_GAS = 200_000  # 演示用的内部调用 gas 预算（被签名绑定）


def compile_vault():
    src = (ROOT / "contracts" / "HybridVault.sol").read_text()
    solcx.install_solc(SOLC_VERSION)
    # paris：不使用 PUSH0，兼容所有主流 EVM 链；via-ir 解决栈过深
    out = solcx.compile_source(src, output_values=["abi", "bin"], solc_version=SOLC_VERSION,
                               optimize=True, optimize_runs=200, via_ir=True, evm_version="paris")
    _, art = next((k, v) for k, v in out.items() if k.endswith(":HybridVault"))
    return art["abi"], art["bin"]


class MigrationDemo:
    def __init__(self):
        self.w3 = Web3(EthereumTesterProvider())
        self.deployer = self.w3.eth.accounts[0]
        self.admin = Account.create()        # 旧的 ECDSA 管理密钥
        self.attacker = Account.create()     # 模拟"量子攻击者"已推出的私钥
        self.recipient = Account.create().address
        self.pq_key = None
        self.log = []

        abi, bytecode = compile_vault()
        factory = self.w3.eth.contract(abi=abi, bytecode=bytecode)
        tx = factory.constructor(self.admin.address, b"\x00" * 32).transact(
            {"from": self.deployer, "value": Web3.to_wei(100, "ether")})
        rc = self.w3.eth.wait_for_transaction_receipt(tx)
        self.vault = self.w3.eth.contract(address=rc.contractAddress, abi=abi)

    # ---------- 工具 ----------
    def state(self):
        v = self.vault.functions
        return {
            "vault": self.vault.address,
            "mode": MODES[v.mode().call()],
            "ecdsa_signer": v.ecdsaSigner().call(),
            "pq_key_hash": "0x" + v.pqKeyHash().call().hex().removeprefix("0x"),
            "nonce": v.nonce().call(),
            "balance": float(Web3.from_wei(self.w3.eth.get_balance(self.vault.address), "ether")),
        }

    def _exec(self, to, value, data, ecdsa_key, use_pq, pq_key=None, next_pq=None):
        """构造并提交一笔金库交易；返回 (成功与否, gas 或错误信息)"""
        next_hash = next_pq.key_hash if next_pq else b"\x00" * 32
        d = self.vault.functions.digest(to, value, data, CALL_GAS, next_hash).call()
        sig = ecdsa_key.sign_message(encode_defunct(primitive=d)).signature if ecdsa_key else b""
        revealed, other = (pq_key.sign(d) if use_pq else (ZERO32, ZERO32))
        fn = self.vault.functions.execute(to, value, data, CALL_GAS, sig, revealed, other, next_hash)
        params = {"from": self.deployer, "gas": 5_000_000}
        try:
            fn.call(params)  # 先模拟，拿到明确的回滚原因
        except Exception as e:
            msg = str(e)
            for err in ["BadEcdsaSignature", "BadPqSignature", "InvalidTransition", "OnlySelf"]:
                sel = bytes(Web3.keccak(text=f"{err}()")[:4])
                # eth-tester 把 4 字节错误选择器以 bytes repr 形式放进消息里
                if repr(sel) in msg or sel.hex() in msg or err in msg:
                    return False, err
            return False, msg[:120]
        rc = self.w3.eth.wait_for_transaction_receipt(fn.transact(params))
        return (True, rc.gasUsed) if rc.status == 1 else (False, "reverted")

    def _record(self, step, desc, ok, detail, expect_ok=True):
        self.log.append({"step": step, "desc": desc, "ok": ok, "detail": detail,
                         "as_expected": ok == expect_ok, "state": self.state()})

    def _self_call(self, fn_name, *args):
        return self.vault.encode_abi(fn_name, args=list(args))

    def _pay(self, ecdsa_key, use_pq, amount=1):
        """用当前后量子密钥签名并轮换到新密钥"""
        nxt = LamportKey.generate() if use_pq else None
        ok, detail = self._exec(self.recipient, Web3.to_wei(amount, "ether"), b"",
                                ecdsa_key, use_pq, self.pq_key, nxt)
        if ok and use_pq:
            self.pq_key = nxt
        return ok, detail

    # ---------- 演示流程 ----------
    def run_all(self):
        self.log = []
        self.pq_key = LamportKey.generate()
        first_key = self.pq_key

        ok, d = self._exec(self.recipient, Web3.to_wei(1, "ether"), b"", self.admin, False)
        self._record(1, "现状：金库仅用 ECDSA，管理员正常转出 1 ETH", ok, d)

        ok, d = self._exec(self.recipient, Web3.to_wei(1, "ether"), b"", self.attacker, False)
        self._record(2, "对照：错误的 ECDSA 密钥被拒绝。但量子攻击者一旦推出管理员私钥，这道防线就失效",
                     ok, d, expect_ok=False)

        data = self._self_call("enableHybrid", first_key.key_hash)
        ok, d = self._exec(self.vault.address, 0, data, self.admin, False)
        self._record(3, "迁移第 1 步：登记后量子公钥，切换到混合模式。地址和资金都不变", ok, d)

        ok, d = self._pay(self.admin, True)
        self._record(4, "混合模式：ECDSA + 后量子双签，转出 1 ETH，后量子密钥自动轮换", ok, d)

        ok, d = self._pay(self.admin, False)
        self._record(5, "安全验证：模拟量子攻击者已掌握 ECDSA 私钥，但没有后量子签名 → 被拒",
                     ok, d, expect_ok=False)

        data = self._self_call("rollbackToEcdsa")
        nxt = LamportKey.generate()
        ok, d = self._exec(self.vault.address, 0, data, self.admin, True, self.pq_key, nxt)
        self._record(6, "可逆性：若后量子方案出问题，双签同意即可回退到仅 ECDSA", ok, d)

        self.pq_key = LamportKey.generate()
        data = self._self_call("enableHybrid", self.pq_key.key_hash)
        ok, d = self._exec(self.vault.address, 0, data, self.admin, False)
        self._record(7, "重新启用混合模式（登记新的后量子公钥）", ok, d)

        data = self._self_call("finalizePqOnly")
        nxt = LamportKey.generate()
        ok, d = self._exec(self.vault.address, 0, data, self.admin, True, self.pq_key, nxt)
        if ok:
            self.pq_key = nxt
        self._record(8, "迁移第 2 步：切换到仅后量子模式，旧 ECDSA 密钥作废", ok, d)

        ok, d = self._pay(self.admin, False)
        self._record(9, "安全验证：旧 ECDSA 私钥（即使被量子破解）已无法动用金库 → 被拒",
                     ok, d, expect_ok=False)

        ok, d = self._pay(None, True)
        self._record(10, "仅后量子模式：只用后量子签名转出 1 ETH", ok, d)
        return self.log
