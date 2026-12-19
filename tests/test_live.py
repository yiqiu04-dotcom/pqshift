"""在本地 EVM 上端到端测试 LiveVault（真实交易签名流程，不碰主网）"""
import os
import sys
import tempfile
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
os.environ["PQSHIFT_HOME"] = tempfile.mkdtemp()
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from eth_account import Account  # noqa: E402
from web3 import Web3, EthereumTesterProvider  # noqa: E402

from pqshift import live  # noqa: E402

live.HOME = Path(os.environ["PQSHIFT_HOME"])
yes = lambda _m: True  # noqa: E731

w3 = Web3(EthereumTesterProvider())
acct = Account.create()
w3.eth.send_transaction({"from": w3.eth.accounts[0], "to": acct.address, "value": Web3.to_wei(10, "ether")})
to = Account.create().address

lv = live.LiveVault(w3, acct)
lv.deploy(yes)
lv.deposit(Web3.to_wei(1, "ether"), yes)
bal = lambda: w3.eth.get_balance(to)  # noqa: E731

lv.execute(to, 10**15, b"", yes)
assert bal() == 10**15 and lv.info()["mode"] == "ECDSA_ONLY"

idx = lv.next_unused_index(lv.load_state())
kh = live.LamportKey.derive(lv.seed(), idx).key_hash
lv.execute(lv.vault.address, 0, lv.self_call("enableHybrid", kh), yes, register_index=idx)
assert lv.info()["mode"] == "HYBRID"

for _ in range(3):  # 连续多笔，验证密钥轮换
    lv.execute(to, 10**15, b"", yes)
assert bal() == 4 * 10**15

# 模拟：签名并落盘后广播前崩溃 → resume 重发同一笔
orig = lv._send
lv._send = lambda tx, c: (_ for _ in ()).throw(KeyboardInterrupt())
try:
    lv.execute(to, 10**15, b"", yes)
except KeyboardInterrupt:
    pass
lv._send = orig
assert lv.load_state()["pending"]
try:
    lv.execute(to, 10**15, b"", yes)
    raise AssertionError("有 pending 时不应允许新签名")
except RuntimeError:
    pass
lv.resume_pending(yes)
assert bal() == 5 * 10**15 and not lv.load_state()["pending"]

# 混合模式下内部调用失败（重复 enableHybrid 会 revert）：交易成功上链、密钥轮换，金库不锁死
before_idx, before_nonce = lv.current_pq_index(), lv.info()["nonce"]
try:  # 预检会在签名前拦下注定失败的调用，一次性密钥不被消耗
    lv.execute(lv.vault.address, 0, lv.self_call("enableHybrid", kh), yes)
    raise AssertionError("预检应拦下")
except AssertionError:
    raise
except Exception:
    assert lv.current_pq_index() == before_idx and not lv.load_state()["pending"]
orig_pre = lv._precheck_inner
lv._precheck_inner = lambda *a: 100_000  # 绕过预检，模拟上链时才失败
rc = lv.execute(lv.vault.address, 0, lv.self_call("enableHybrid", kh), yes)
lv._precheck_inner = orig_pre
assert rc.get("inner_failed") and lv.info()["mode"] == "HYBRID"
assert lv.info()["nonce"] == before_nonce + 1 and lv.current_pq_index() > before_idx
lv.execute(to, 10**15, b"", yes)  # 之后仍能正常转账
assert bal() == 6 * 10**15

# 同一把密钥不能签第二次
st = lv.load_state()
assert lv.current_pq_index() not in st["used"]

lv.execute(lv.vault.address, 0, lv.self_call("rollbackToEcdsa"), yes)
assert lv.info()["mode"] == "ECDSA_ONLY"

idx = lv.next_unused_index(lv.load_state())
kh = live.LamportKey.derive(lv.seed(), idx).key_hash
lv.execute(lv.vault.address, 0, lv.self_call("enableHybrid", kh), yes, register_index=idx)
lv.execute(lv.vault.address, 0, lv.self_call("finalizePqOnly"), yes)
assert lv.info()["mode"] == "PQ_ONLY"
lv.execute(to, 10**15, b"", yes)
assert bal() == 7 * 10**15

# 仅后量子模式下转账失败（金额超过余额）同样不锁死
# 预检会拦下这笔，所以先绕过预检，模拟"签名时可行、上链时已失败"的情况
lv._precheck_inner = lambda *a: 60_000
rc = lv.execute(to, 10**30, b"", yes)
assert rc.get("inner_failed") and bal() == 7 * 10**15
lv.execute(to, 10**15, b"", yes)
assert bal() == 8 * 10**15

# 本地状态丢失后，仅靠种子也能找回当前密钥
p = lv._base().with_suffix(".json")
p.unlink()
assert lv.current_pq_index() >= 0
print("全部通过", lv.info())
