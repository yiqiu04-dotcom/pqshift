"""管理界面 E2E：真实 Chrome 打开 web/app.html，注入模拟 EIP-1193 钱包，像用户一样点按钮走完整流程。"""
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
from tests.browser import Chrome, find_chrome

WEB = Path(__file__).resolve().parent.parent / "web"
pytestmark = pytest.mark.skipif(not find_chrome(), reason="未安装 Chrome")
PW = "correct horse battery"
RCPT = Account.from_key("0x" + "43" * 32).address

# 模拟钱包：页面加载前注入，懒加载 ethers；转发 RPC，本地用开发私钥签名
MOCK = """
(() => {
  let w = null; const ls = {};
  const wallet = () => w || (w = new ethers.Wallet(__KEY__,
      new ethers.JsonRpcProvider(__RPC__, undefined, { cacheTimeout: -1, staticNetwork: true })));
  const big = (x) => (x == null ? undefined : BigInt(x));
  window.__walletLog = [];
  window.ethereum = {
    isMetaMask: true,
    on(ev, f) { (ls[ev] = ls[ev] || []).push(f); },
    removeListener() {},
    async request({ method, params = [] }) {
      window.__walletLog.push(method);
      const W = wallet();
      switch (method) {
        case "eth_requestAccounts": case "eth_accounts": return [W.address];
        case "personal_sign": return W.signMessage(ethers.getBytes(params[0]));
        case "eth_signTypedData_v4": {
          const t = JSON.parse(params[1]); delete t.types.EIP712Domain;
          window.__typed = t;
          return W.signTypedData(t.domain, t.types, t.message);
        }
        case "eth_sendTransaction": {
          const t = params[0];
          const tx = await W.sendTransaction({ to: t.to || null, data: t.data, value: big(t.value),
                                                gasLimit: big(t.gas || t.gasLimit) });
          return tx.hash;
        }
        default: return W.provider.send(method, params);
      }
    },
  };
})();
"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def app():
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    rpc_srv, _ = serve(0)
    rpc = f"http://127.0.0.1:{rpc_srv.server_address[1]}"
    web = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(WEB)))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    br = Chrome()
    br.cmd("Page.addScriptToEvaluateOnNewDocument",
           {"source": MOCK.replace("__KEY__", json.dumps(DEV_KEY)).replace("__RPC__", json.dumps(rpc))})
    br.url = f"http://127.0.0.1:{web.server_address[1]}/app.html"
    yield br, Web3(HTTPProvider(rpc))
    br.close()
    web.shutdown()
    rpc_srv.shutdown()


def click(br, el):
    if el not in ("cfOk", "cfNo"):  # 确认框按钮在动作进行中点击
        br.wait("!window.PQApp.state.busy", 60)
    br.js(f"document.getElementById({json.dumps(el)}).click()")


def fill(br, el, v):
    br.js(f"document.getElementById({json.dumps(el)}).value = {json.dumps(v)}")


def text(br, el):
    return br.js(f"document.getElementById({json.dumps(el)}).textContent")


def visible(br, el):
    return f"!document.getElementById({json.dumps(el)}).classList.contains('hidden')"


def idle(br):
    br.wait("!window.PQApp.state.busy", 60)


def toast(br, contains, timeout=60):
    try:
        br.wait(f"document.getElementById('toast').textContent.includes({json.dumps(contains)})", timeout)
    except TimeoutError:
        raise AssertionError(f"提示里没有「{contains}」，实际：{text(br, 'toast')!r}；日志：{text(br, 'log')[:300]!r}")
    t = text(br, "toast")
    br.js("document.getElementById('toast').textContent = ''")
    return t


def sign(br, approve=True):
    """等签名确认框弹出并点签名/取消"""
    br.wait("document.getElementById('confirm').open", 60)
    click(br, "cfOk" if approve else "cfNo")


def mode_btn(br, label):
    br.wait("!window.PQApp.state.busy", 60)
    br.wait(f"[...document.querySelectorAll('#modeBtns button')].some(b => b.textContent === {json.dumps(label)})")
    br.js(f"[...document.querySelectorAll('#modeBtns button')].find(b => b.textContent === {json.dumps(label)}).click()")


def open_app(br):
    br.goto(br.url, "window.PQApp")
    assert br.js("document.getElementById('notice').classList.contains('hidden')")
    br.js("document.getElementById('netSel').value = '0'")  # 测试用本地链，不切网络
    click(br, "connect")
    br.wait(visible(br, "pick"))


STATE = {}


def test_create_vault_wizard(app):
    br, w3 = app
    open_app(br)
    click(br, "goCreate")
    seed = text(br, "seedBox")
    assert len(seed) == 66
    click(br, "c1next")
    fill(br, "seedCheck", "deadbeef")
    click(br, "c2next")
    assert "不一致" in toast(br, "不一致")
    fill(br, "seedCheck", seed[-8:])
    click(br, "c2next")
    br.wait(visible(br, "c3"))
    fill(br, "pw1", "short")
    click(br, "deploy")
    assert "至少 10 位" in toast(br, "至少")
    fill(br, "pw1", PW)
    fill(br, "pw2", PW + "x")
    click(br, "deploy")
    toast(br, "不一致")
    fill(br, "pw2", PW)
    click(br, "deploy")
    br.wait(visible(br, "dash"), 90)
    idle(br)
    assert text(br, "dMode") == "混合"
    assert text(br, "dKey") == "#0"
    assert text(br, "netBanner") == "本地开发链"
    assert text(br, "seedBox") == ""
    # 种子没有明文落盘
    assert seed[2:] not in br.js("JSON.stringify(localStorage)")
    STATE.update(seed=seed, vault=br.js("document.getElementById('dAddr').dataset.addr"))


def test_deposit_and_send(app):
    br, w3 = app
    fill(br, "depAmt", "abc")
    click(br, "doDeposit")
    toast(br, "有效数量")
    fill(br, "depAmt", "2")
    click(br, "doDeposit")
    toast(br, "存入成功")
    assert w3.eth.get_balance(STATE["vault"]) == Web3.to_wei(2, "ether")
    fill(br, "txTo", "0x1234")
    fill(br, "txAmt", "0.5")
    click(br, "doSend")
    toast(br, "收款地址格式")
    fill(br, "txTo", RCPT)
    fill(br, "txAmt", "99")
    click(br, "doSend")
    toast(br, "余额不足")
    # 取消签名：不上链、不消耗密钥
    fill(br, "txAmt", "0.5")
    click(br, "doSend")
    sign(br, approve=False)
    toast(br, "已取消")
    assert br.js("JSON.parse(localStorage.getItem(Object.keys(localStorage)[0])).used.length") == 0
    click(br, "doSend")
    sign(br)
    toast(br, "成功", 90)
    idle(br)
    assert w3.eth.get_balance(RCPT) == Web3.to_wei(0.5, "ether")
    assert text(br, "dKey") == "#1" and text(br, "dNonce") == "1"


def test_rollback_and_reenable(app):
    br, _ = app
    mode_btn(br, "切回一把钥匙（仅 ECDSA）")
    sign(br)
    toast(br, "成功", 90)
    idle(br)
    assert text(br, "dMode") == "仅 ECDSA"
    mode_btn(br, "开启两把钥匙（混合模式）")
    sign(br)
    toast(br, "成功", 90)
    idle(br)
    assert text(br, "dMode") == "混合"
    assert br.js("document.querySelector('.steps li.on').dataset.m") == "HYBRID"
    assert "随时可以停" in text(br, "exitHint")
    assert br.js("document.querySelector('#journey li.on').textContent").startswith("4")


def test_reload_unlock_and_resend(app):
    br, w3 = app
    open_app(br)
    assert br.js("document.querySelectorAll('#known .vault-item').length") == 1
    br.js("document.querySelector('#known .vault-item button').click()")
    br.wait(visible(br, "unlock"))
    fill(br, "unPw", "wrong password!!")
    click(br, "doUnlock")
    toast(br, "密码错误")
    fill(br, "unPw", PW)
    click(br, "doUnlock")
    br.wait(visible(br, "dash"))
    idle(br)
    # 模拟“签了名、广播前页面崩溃”：钱包第一次发交易时报错
    br.js("""(() => { const r = window.ethereum.request; let n = 0;
      window.ethereum.request = async (a) => { if (a.method === 'eth_sendTransaction' && n++ === 0)
        throw new Error('网络中断'); return r(a); }; })()""")
    before = w3.eth.get_balance(RCPT)
    fill(br, "txTo", RCPT)
    fill(br, "txAmt", "0.25")
    click(br, "doSend")
    sign(br)
    toast(br, "网络中断")
    idle(br)
    br.wait(visible(br, "pendingBar"))
    click(br, "resend")
    toast(br, "已重发", 90)
    idle(br)
    assert w3.eth.get_balance(RCPT) - before == Web3.to_wei(0.25, "ether")
    assert not br.js(visible(br, "pendingBar"))


def test_new_device_import_and_finalize(app):
    br, w3 = app
    br.goto(br.url, "window.PQApp")
    br.js("localStorage.clear()")  # 新设备：本地什么都没有
    open_app(br)
    assert br.js("document.querySelectorAll('#known .vault-item').length") == 0
    click(br, "goImport")
    fill(br, "impAddr", STATE["vault"])
    fill(br, "impSeed", "0x" + "22" * 32)  # 错误种子
    fill(br, "impPw", PW)
    click(br, "doImport")
    toast(br, "不匹配")
    br.js("localStorage.clear()")
    fill(br, "impSeed", STATE["seed"])
    fill(br, "impPw", PW)
    click(br, "doImport")
    br.wait(visible(br, "dash"))
    idle(br)
    br.js("window.confirm = () => true")
    mode_btn(br, "最终锁定：只认新钥匙（不可撤回）")
    sign(br)
    toast(br, "成功", 90)
    idle(br)
    assert text(br, "dMode") == "仅后量子"
    assert br.js("document.querySelectorAll('#modeBtns button').length") == 0
    before = w3.eth.get_balance(RCPT)
    fill(br, "txTo", RCPT)
    fill(br, "txAmt", "0.1")
    click(br, "doSend")
    sign(br)
    toast(br, "成功", 90)
    assert w3.eth.get_balance(RCPT) - before == Web3.to_wei(0.1, "ether")
    idle(br)
    # 最终锁定后仍可一键全部退回钱包
    assert br.js("document.querySelectorAll('#journey li.done').length") == 5
    click(br, "doExit")
    try:
        br.wait("document.getElementById('confirm').open", 60)
    except TimeoutError:
        raise AssertionError(f"toast={text(br, 'toast')!r} log={text(br, 'log')[:300]!r}")
    assert "退回" in text(br, "cfPlain") and "自己的钱包" in text(br, "cfPlain")
    click(br, "cfOk")
    toast(br, "成功", 90)
    idle(br)
    assert w3.eth.get_balance(STATE["vault"]) == 0
    assert not br.js(visible(br, "doExit"))


def test_bsc_switch_and_mainnet_gate(app):
    br, _ = app
    br.goto(br.url, "window.PQApp")
    # 模拟钱包里还没有 BSC：switch 报 4902，add 后才能切换
    br.js("""(() => { const r = window.ethereum.request; window.__chain = null; window.__added = [];
      window.ethereum.request = async (a) => {
        if (a.method === 'wallet_switchEthereumChain') {
          if (!window.__added.length) { const e = new Error('Unrecognized chain'); e.code = 4902; throw e; }
          window.__chain = a.params[0].chainId; return null; }
        if (a.method === 'wallet_addEthereumChain') { window.__added.push(a.params[0]); return null; }
        if (a.method === 'eth_chainId' && window.__chain) return window.__chain;
        return r(a); }; })()""")
    # 下拉框里不再有主网
    assert br.js("[...document.querySelectorAll('#netSel option')].map(o => o.value)") == ["97", "0"]
    br.js("document.getElementById('netSel').value = '97'")
    click(br, "connect")
    br.wait("window.__added.length > 0")
    br.wait("!window.PQApp.state.busy", 60)
    added = br.js("window.__added")
    assert added[0]["chainId"] == "0x61"
    assert added[0]["nativeCurrency"]["symbol"] == "tBNB"
    assert added[0]["blockExplorerUrls"] == ["https://testnet.bscscan.com"]
    # 钱包停在主网（链 56）时，「保持当前网络」也要拒绝
    br.goto(br.url, "window.PQApp")
    br.js("""(() => { const r = window.ethereum.request;
      window.ethereum.request = async (a) => a.method === 'eth_chainId' ? '0x38' : r(a); })()""")
    br.js("document.getElementById('netSel').value = '0'")
    click(br, "connect")
    toast(br, "目前只支持 BSC 测试网")


def test_no_js_errors(app):
    br, _ = app
    assert not [c for c in br.console if c.startswith("EXC")], br.console
