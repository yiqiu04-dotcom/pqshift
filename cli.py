"""PQShift 真实链上迁移命令行。

  export PQSHIFT_PRIVATE_KEY=0x...      # 当前钱包私钥，只从环境变量读取
  python cli.py scan                     # 扫描当前钱包的公钥暴露情况
  python cli.py pubkey [地址] [--tx 0x..] # 从链上签名还原公钥（查任意地址时无需私钥）
  python cli.py deploy                   # 部署金库（ECDSA 签名人 = 当前钱包）
  python cli.py deposit 0.01             # 存入 BNB
  python cli.py --vault 0x.. status
  python cli.py --vault 0x.. withdraw <to> 0.001 [--token 0x..]
  python cli.py --vault 0x.. enable-hybrid | rollback | finalize-pq | resume
"""
import argparse
import os
import sys
import warnings

warnings.filterwarnings("ignore")

from eth_account import Account  # noqa: E402
from web3 import Web3  # noqa: E402
from web3.middleware import ExtraDataToPOAMiddleware  # noqa: E402

from pqshift.lamport import LamportKey  # noqa: E402
from pqshift.live import LiveVault  # noqa: E402
from pqshift.pubkey import RecoveryError, recover_for_address  # noqa: E402
from pqshift.scanner import CHAINS, Scanner  # noqa: E402

TESTNET = {"name": "BNB Chain 测试网", "rpc": "https://bsc-testnet-rpc.publicnode.com", "symbol": "tBNB"}


def confirm_factory(yes: bool):
    def confirm(msg: str) -> bool:
        print(f"  {msg}")
        if yes:
            return True
        return input("  确认继续？输入 yes：").strip().lower() == "yes"
    return confirm


def print_pubkey(w3, address, tx_hash):
    """从该地址发出的交易签名中还原公钥并打印"""
    try:
        r = recover_for_address(w3, address, tx_hash, max_blocks=50)
    except RecoveryError as e:
        sys.exit(f"  还原失败：{e}")
    print(f"  交易：{r['tx_hash']}（区块 {r['block']}，类型 {r['tx_type']}）")
    print(f"  签名：v={r['v']}  r={r['r']}  s={r['s']}")
    print(f"  公钥 X：{r['x']}")
    print(f"  公钥 Y：{r['y']}")
    print(f"  未压缩：{r['public_key']}")
    print(f"  压缩：  {r['public_key_compressed']}")
    print(f"  校验：keccak256(公钥)[12:] = {r['sender']}  ✅ 与地址一致")
    print("  该公钥已公开在链上，量子计算机可用 Shor 算法据此求出私钥。")


def main():
    ap = argparse.ArgumentParser(description="PQShift 链上迁移")
    ap.add_argument("--network", choices=["bsc", "bsc-testnet"], default="bsc")
    ap.add_argument("--vault")
    ap.add_argument("-y", "--yes", action="store_true", help="跳过确认（慎用）")
    ap.add_argument("--tx", help="pubkey：指定一笔该地址发出的交易哈希")
    ap.add_argument("cmd", choices=["scan", "pubkey", "deploy", "deposit", "status", "withdraw",
                                    "enable-hybrid", "rollback", "finalize-pq", "resume"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--token", help="ERC20 合约地址（withdraw 时转代币）")
    a = ap.parse_args()

    net = CHAINS["bsc"] if a.network == "bsc" else TESTNET
    w3 = Web3(Web3.HTTPProvider(os.environ.get("PQSHIFT_RPC", net["rpc"]), request_kwargs={"timeout": 30}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    if a.cmd == "pubkey" and a.args:  # 查任意地址不需要私钥
        return print_pubkey(w3, a.args[0], a.tx)
    key = os.environ.get("PQSHIFT_PRIVATE_KEY")
    if not key:
        sys.exit("请先设置环境变量 PQSHIFT_PRIVATE_KEY")
    acct = Account.from_key(key)
    confirm = confirm_factory(a.yes)
    print(f"网络：{net['name']}（chainId {w3.eth.chain_id}）  钱包：{acct.address}  "
          f"余额：{Web3.from_wei(w3.eth.get_balance(acct.address), 'ether'):.6f} {net['symbol']}")

    if a.cmd == "scan":
        f = Scanner(w3=w3).scan(acct.address, recover=False)
        print(f"  风险：{f.risk}  {f.reason}")
        if f.exposed:
            print("  运行 python cli.py pubkey 可从链上签名还原出你的公钥")
        return
    if a.cmd == "pubkey":
        return print_pubkey(w3, acct.address, a.tx)
    if a.cmd == "deploy":
        if not confirm(f"将在 {net['name']} 部署 HybridVault（未审计合约，请只放少量资金）"):
            sys.exit("已取消")
        lv = LiveVault(w3, acct)
        addr = lv.deploy(confirm)
        print(f"  金库已部署：{addr}")
        print(f"  后量子种子：{lv._base().with_suffix('.seed')}  ← 务必备份，丢失后混合/后量子模式下资金无法动用")
        return

    if not a.vault:
        sys.exit("该命令需要 --vault 金库地址")
    lv = LiveVault(w3, acct, a.vault)
    info = lv.info()
    if info["ecdsa_signer"] != acct.address and info["mode"] != "PQ_ONLY":
        sys.exit(f"当前钱包不是该金库的 ECDSA 签名人（{info['ecdsa_signer']}）")

    if a.cmd == "status":
        for k, v in info.items():
            print(f"  {k:13} {v}")
    elif a.cmd == "resume":
        lv.resume_pending(confirm) or print("  没有待处理的交易")
    elif a.cmd == "deposit":
        lv.deposit(Web3.to_wei(a.args[0], "ether"), confirm)
        print(f"  已存入，金库余额 {lv.info()['balance']}")
    elif a.cmd == "withdraw":
        to, amount = a.args[0], a.args[1]
        if a.token:
            amt = int(float(amount) * 10 ** lv.token_decimals(a.token))
            lv.execute(a.token, 0, lv.erc20_transfer_data(to, amt), confirm)
        else:
            lv.execute(to, Web3.to_wei(amount, "ether"), b"", confirm)
        print("  转出成功")
    elif a.cmd == "enable-hybrid":
        st = lv.load_state()
        idx = lv.next_unused_index(st)
        kh = LamportKey.derive(lv.seed(), idx).key_hash
        lv.execute(lv.vault.address, 0, lv.self_call("enableHybrid", kh), confirm, register_index=idx)
        print(f"  已切换到混合模式，登记后量子密钥 #{idx}")
    elif a.cmd == "rollback":
        lv.execute(lv.vault.address, 0, lv.self_call("rollbackToEcdsa"), confirm)
        print("  已回退到仅 ECDSA")
    elif a.cmd == "finalize-pq":
        if not confirm("切换到仅后量子模式后 ECDSA 永久失效，资金只能靠后量子种子动用，不可逆"):
            sys.exit("已取消")
        lv.execute(lv.vault.address, 0, lv.self_call("finalizePqOnly"), confirm)
        print("  已切换到仅后量子模式")
    print(f"  当前模式：{lv.info()['mode']}")


if __name__ == "__main__":
    main()
