"""浏览器端 E2E：真实 Chrome 里跑 web/lamport.js + web/vault.js，连本地开发链，Python 端交叉验证。"""
import functools
import json
import os
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from eth_account import Account
from web3 import HTTPProvider, Web3

from pqshift.devnet import DEV_KEY, serve
from pqshift.lamport import LamportKey, verify
from tests.browser import Chrome, find_chrome

WEB = Path(__file__).resolve().parent.parent / "web"
pytestmark = pytest.mark.skipif(not find_chrome(), reason="未安装 Chrome")
SEED = "0x" + "11" * 32
PASSWORD = "correct horse battery"


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def stack():
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    rpc_srv, dn = serve(0)
    rpc_url = f"http://127.0.0.1:{rpc_srv.server_address[1]}"
    web = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(WEB)))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    br = Chrome()
    br.goto(f"http://127.0.0.1:{web.server_address[1]}/test.html", "window.PQVault && window.ARTIFACT")
    br.js(f"setup({json.dumps(rpc_url)}, {json.dumps(DEV_KEY)})")
    yield br, Web3(HTTPProvider(rpc_url))
    br.close()
    web.shutdown()
    rpc_srv.shutdown()


def run(br, body, timeout=120):
    r = br.js(f"run(async () => {{ {body} }})", timeout=timeout)
    return r


def ok(br, body, timeout=120):
    r = run(br, body, timeout)
    assert r["ok"], r["error"]
    return r["value"]


def test_lamport_matches_python(stack):
    br, _ = stack
    for idx in (0, 1, 7, 2**40):
        key = LamportKey.derive(bytes.fromhex(SEED[2:]), idx)
        assert ok(br, f"return PQLamport.LamportKey.derive('{SEED}', {idx}).keyHash") == "0x" + key.key_hash.hex()
    digest = "0x" + "a5" * 16 + "0f" * 16
    sig = ok(br, f"return PQLamport.LamportKey.derive('{SEED}', 3).sign('{digest}')")
    key = LamportKey.derive(bytes.fromhex(SEED[2:]), 3)
    assert verify(bytes.fromhex(digest[2:]), [bytes.fromhex(x[2:]) for x in sig["revealed"]],
                  [bytes.fromhex(x[2:]) for x in sig["other"]], key.key_hash)
    # 同一把密钥对象不能签第二次
    r = run(br, f"const k = PQLamport.LamportKey.derive('{SEED}', 3); k.sign('{digest}'); k.sign('{digest}')")
    assert not r["ok"] and "只能签名一次" in r["error"]


def test_seed_encryption(stack):
    br, _ = stack
    enc = ok(br, f"return PQVault.encryptSeed('{SEED}', '{PASSWORD}')", 60)
    assert SEED[2:] not in json.dumps(enc)
    assert ok(br, f"return PQVault.decryptSeed({json.dumps(enc)}, '{PASSWORD}')", 60) == SEED
    r = run(br, f"return PQVault.decryptSeed({json.dumps(enc)}, 'wrong password!')", 60)
    assert not r["ok"] and "密码错误" in r["error"]
    assert not run(br, f"return PQVault.encryptSeed('{SEED}', 'short')")["ok"]


RCPT = Account.from_key("0x" + "42" * 32).address


def test_hybrid_lifecycle(stack):
    br, w3 = stack
    addr = ok(br, f"return client.deploy('{SEED}', '{PASSWORD}', {{hybrid: true}})")
    info = ok(br, "return client.info()")
    assert info["mode"] == "HYBRID" and info["nonce"] == 0
    assert info["pqKeyHash"] == "0x" + LamportKey.derive(bytes.fromhex(SEED[2:]), 0).key_hash.hex()
    ok(br, "return client.deposit(ethers.parseEther('5')).then(() => 1)")
    assert w3.eth.get_balance(addr) == Web3.to_wei(5, "ether")

    r = ok(br, f"return client.sendEth('{RCPT}', ethers.parseEther('1'))")
    assert not r["innerFailed"]
    assert w3.eth.get_balance(RCPT) == Web3.to_wei(1, "ether")
    info = ok(br, "return client.info()")
    assert info["nonce"] == 1 and not info["pending"] and info["keyIndex"] == 1
    assert info["pqKeyHash"] == "0x" + LamportKey.derive(bytes.fromhex(SEED[2:]), 1).key_hash.hex()

    # 预检失败（余额不足）不签名、不消耗密钥
    r = run(br, f"return client.sendEth('{RCPT}', ethers.parseEther('100'))")
    assert not r["ok"] and "未签名" in r["error"]
    st = ok(br, "return client.loadState()")
    assert st["used"] == [0] and st["pending"] is None
    # 用户在确认框点取消
    r = run(br, f"return client.sendEth('{RCPT}', 1n, {{confirm: async () => false}})")
    assert not r["ok"] and "已取消" in r["error"]
    assert ok(br, "return client.loadState().used") == [0]


def test_crash_after_sign_resends_same_tx(stack):
    """签名后广播失败（断网 / 页面崩溃）：重发同一份 calldata，绝不重新签名"""
    br, w3 = stack
    before = w3.eth.get_balance(RCPT)
    r = run(br, f"""
        const real = client.signer;
        client.signer = new Proxy(real, {{ get(t, p) {{
          if (p === 'sendTransaction') return async () => {{ throw new Error('network down'); }};
          const v = t[p]; return typeof v === 'function' ? v.bind(t) : v; }} }});
        try {{ await client.sendEth('{RCPT}', ethers.parseEther('1')); }}
        finally {{ client.signer = real; }}""")
    assert not r["ok"] and "network down" in r["error"]
    st = ok(br, "return client.loadState()")
    assert st["pending"] and st["used"] == [0, 1]
    calldata = st["pending"]["calldata"]
    # 有未确认交易时拒绝签新的
    r = run(br, f"return client.sendEth('{RCPT}', 1n)")
    assert not r["ok"] and "未确认" in r["error"]
    r = ok(br, "return client.resumePending()")
    tx = w3.eth.get_transaction(r["hash"])
    assert "0x" + bytes(tx["input"]).hex() == calldata
    assert w3.eth.get_balance(RCPT) - before == Web3.to_wei(1, "ether")
    info = ok(br, "return client.info()")
    assert info["nonce"] == 2 and not info["pending"] and info["keyIndex"] == 2


def test_restore_on_new_device_and_finalize(stack):
    """新设备：只凭金库地址 + 种子恢复，继续签名，最后切到仅后量子"""
    br, w3 = stack
    addr = ok(br, "return client.vault.target")
    ok(br, f"""window.store = new MemStorage();
        window.client = await new PQVault.VaultClient({{provider, signer: wallet, artifact: ARTIFACT, storage: store}}).init();
        return client.importVault('{addr}', '{SEED}', '{PASSWORD}')""")
    # 种子错了要拒绝
    r = run(br, f"""const c = await new PQVault.VaultClient({{provider, signer: wallet, artifact: ARTIFACT,
        storage: new MemStorage()}}).init(); return c.importVault('{addr}', '0x{"22" * 32}', '{PASSWORD}')""")
    assert not r["ok"] and "不匹配" in r["error"]

    ok(br, "client.lock(); return 1")
    r = run(br, f"return client.sendEth('{RCPT}', 1n)")
    assert not r["ok"] and "解锁" in r["error"]
    ok(br, f"return client.unlock('{PASSWORD}')")
    ok(br, f"return client.sendEth('{RCPT}', 1n)")
    assert ok(br, "return client.info()")["keyIndex"] == 3

    ok(br, "return client.finalizePqOnly()")
    info = ok(br, "return client.info()")
    assert info["mode"] == "PQ_ONLY" and info["ecdsaSigner"] == "0x" + "00" * 20
    before = w3.eth.get_balance(RCPT)
    ok(br, f"return client.sendEth('{RCPT}', ethers.parseEther('0.5'))")
    assert w3.eth.get_balance(RCPT) - before == Web3.to_wei(0.5, "ether")
    # 仅后量子模式下不可再回退
    r = run(br, "return client.rollbackToEcdsa()")
    assert not r["ok"] and "未签名" in r["error"]


def test_ecdsa_vault_enable_hybrid_and_rollback(stack):
    br, _ = stack
    seed2 = "0x" + "33" * 32
    ok(br, f"return client.deploy('{seed2}', '{PASSWORD}', {{hybrid: false}})")
    assert ok(br, "return client.info()")["mode"] == "ECDSA_ONLY"
    ok(br, "return client.deposit(10n ** 17n).then(() => 1)")
    ok(br, f"return client.sendEth('{RCPT}', 1000n)")
    ok(br, "return client.enableHybrid()")
    info = ok(br, "return client.info()")
    assert info["mode"] == "HYBRID" and info["keyIndex"] == 0
    assert info["pqKeyHash"] == "0x" + LamportKey.derive(bytes.fromhex(seed2[2:]), 0).key_hash.hex()
    ok(br, "return client.rollbackToEcdsa()")
    assert ok(br, "return client.info()")["mode"] == "ECDSA_ONLY"
    # 再次升级时序号只增不减：0 已签过回退交易，1 已作为“下一把”公开过，取 2
    ok(br, "return client.enableHybrid()")
    st = ok(br, "return client.loadState()")
    assert st["registered"] == 2 and st["used"] == [0]
    assert not any("EXC" in c for c in br.console), br.console
