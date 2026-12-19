/* PQShift 金库管理界面。钱包走 EIP-1193（window.ethereum），种子只在本地加密保存。 */
(function () {
  "use strict";
  const E = window.ethers;
  const $ = (id) => document.getElementById(id);
  const SECTIONS = ["pick", "create", "import", "unlock", "dash"];
  const S = { client: null, artifact: null, seed: null, busy: false, net: null };

  // 支持的网络。chainIdHex 用于 wallet_switchEthereumChain / wallet_addEthereumChain
  const NETWORKS = {
    56: { name: "BNB Smart Chain 主网", symbol: "BNB", mainnet: true, explorer: "https://bscscan.com",
          rpc: ["https://bsc-dataseed.bnbchain.org", "https://bsc-rpc.publicnode.com"] },
    97: { name: "BNB Smart Chain 测试网", symbol: "tBNB", mainnet: false, explorer: "https://testnet.bscscan.com",
          rpc: ["https://data-seed-prebsc-1-s1.bnbchain.org:8545", "https://bsc-testnet-rpc.publicnode.com"] },
  };
  const LOCAL = { name: "本地开发链", symbol: "ETH", mainnet: false, explorer: null };
  const netOf = (id) => NETWORKS[id] || (id === 131277322940537 || id === 1337 || id === 31337 ? LOCAL : null);

  const show = (id) => SECTIONS.forEach((s) => $(s).classList.toggle("hidden", s !== id));
  const short = (a) => a.slice(0, 6) + "…" + a.slice(-4);
  let toastTimer;
  function toast(msg, err) {
    const t = $("toast");
    t.textContent = msg;
    t.className = err ? "err" : "";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), err ? 8000 : 4000);
  }
  /** 区块浏览器链接；kind = "tx" | "address" */
  function explorerLink(kind, v) {
    if (!S.net || !S.net.explorer || !/^0x[0-9a-fA-F]+$/.test(v || "")) return null;
    const a = document.createElement("a");
    a.href = `${S.net.explorer}/${kind}/${v}`;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = short(v) + " ↗";
    return a;
  }
  function log(msg, tx) {
    const d = document.createElement("div");
    d.textContent = new Date().toLocaleTimeString() + "  " + msg + " "; // textContent：防止 XSS
    const a = tx && explorerLink(tx.length === 66 ? "tx" : "address", tx);
    if (a) d.append(a);
    $("log").prepend(d);
  }
  /** 取出给用户看的错误原因（ethers 会把钱包错误包成 "could not coalesce error"） */
  function errMsg(e) {
    for (let x = e, i = 0; x && i < 5; i++) {
      if (x.code === 4001 || x.code === "ACTION_REJECTED") return "你在钱包中拒绝了请求";
      const inner = x.error || (x.info && x.info.error) || x.cause;
      if (!inner) return x.reason || x.shortMessage || x.message || String(x);
      x = inner;
    }
    return String(e);
  }

  /** 包装按钮动作：防重复点击、统一报错 */
  function action(btn, fn) {
    (typeof btn === "string" ? $(btn) : btn).addEventListener("click", async () => {
      if (S.busy) return;
      S.busy = true;
      document.querySelectorAll("button").forEach((b) => (b.disabled = true));
      try { await fn(); } catch (e) {
        toast(errMsg(e), true);
        log("失败：" + errMsg(e));
        // 失败后同步面板，例如显示「重发未确认交易」
        if (!$("dash").classList.contains("hidden")) await refresh().catch(() => {});
      }
      finally {
        S.busy = false;
        document.querySelectorAll("button").forEach((b) => (b.disabled = false));
      }
    });
  }

  /** 签名前的确认框（一次性密钥签了就不能撤回） */
  function confirmSign({ mode, to, value, data, callGas }) {
    const self = S.client && to.toLowerCase() === S.client.vault.target.toLowerCase();
    const rows = [["模式", mode], ["目标", self ? "金库自身（管理操作）" : to],
                  ["金额", E.formatEther(value) + " " + S.net.symbol], ["调用数据", data === "0x" ? "无" : data.slice(0, 10) + "…"],
                  ["内部 gas 预算", callGas.toLocaleString()]];
    const body = $("cfBody");
    body.replaceChildren(...rows.map(([k, v]) => {
      const p = document.createElement("p");
      p.innerHTML = "<span class='mute'></span> <span class='mono'></span>";
      p.children[0].textContent = k + "：";
      p.children[1].textContent = v;
      return p;
    }));
    const dlg = $("confirm");
    return new Promise((resolve) => {
      const done = (v) => { dlg.close(); $("cfOk").onclick = $("cfNo").onclick = null; resolve(v); };
      $("cfOk").onclick = () => done(true);
      $("cfNo").onclick = () => done(false);
      dlg.oncancel = () => done(false);
      $("cfOk").disabled = $("cfNo").disabled = false;
      dlg.showModal();
    });
  }

  /** 让钱包切到指定链；钱包里没有这条链时先添加 */
  async function switchChain(id) {
    const n = NETWORKS[id], chainId = "0x" + id.toString(16);
    try {
      await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId }] });
    } catch (e) {
      if (e.code !== 4902 && !(e.data && e.data.originalError && e.data.originalError.code === 4902)) throw e;
      await window.ethereum.request({ method: "wallet_addEthereumChain", params: [{ chainId, chainName: n.name,
        nativeCurrency: { name: "BNB", symbol: n.symbol, decimals: 18 }, rpcUrls: n.rpc, blockExplorerUrls: [n.explorer] }] });
      // 部分钱包添加后不会自动切过去
      await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId }] });
    }
  }

  async function connect() {
    if (!window.ethereum) throw new Error("未检测到钱包，请安装 MetaMask 等浏览器钱包");
    await window.ethereum.request({ method: "eth_requestAccounts" });
    const want = Number($("netSel").value);
    let cur = Number(await window.ethereum.request({ method: "eth_chainId" }));
    if (want && cur !== want) {
      S.connecting = true;
      try { await switchChain(want); } finally { setTimeout(() => (S.connecting = false), 1500); }
      cur = Number(await window.ethereum.request({ method: "eth_chainId" }));
      if (cur !== want) throw new Error("钱包没有切换到所选网络");
    }
    const net = netOf(cur);
    if (!net) throw new Error(`当前钱包网络（链 ${cur}）不受支持，请选择 BSC 主网或测试网`);
    if (net.mainnet && localStorage.getItem("pqshift:mainnetAck") !== "1") {
      const ok = window.confirm("你正在连接 BSC 主网，会使用真实 BNB。\n\n本合约尚未经过第三方安全审计，可能存在导致资金损失的漏洞。" +
        "请只存入你能承受全部损失的小额资金。\n\n确定继续？");
      if (!ok) throw new Error("已取消连接主网");
      localStorage.setItem("pqshift:mainnetAck", "1");
    }
    // 切链后必须新建 provider，否则 ethers 会报 network changed
    const provider = new E.BrowserProvider(window.ethereum, "any");
    const signer = await provider.getSigner();
    S.artifact = S.artifact || (await (await fetch("vault-artifact.json")).json());
    S.client = await new PQVault.VaultClient({ provider, signer, artifact: S.artifact }).init();
    S.net = net;
    $("acct").textContent = `${short(S.client.account)} · ${net.name}`;
    $("connect").textContent = "已连接";
    $("netBanner").textContent = net.mainnet ? "⚠ 主网 · 真实资金 · 合约未审计" : net === LOCAL ? "本地开发链" : "测试网 · 测试币无价值";
    $("netBanner").className = "netbanner " + (net.mainnet ? "main" : "test");
    renderPick();
  }

  function renderPick() {
    S.client.lock();
    const list = S.client.knownVaults();
    const box = $("known");
    box.replaceChildren();
    if (!list.length) box.innerHTML = "<p class='mute'>本设备上还没有金库。</p>";
    for (const a of list) {
      const row = document.createElement("div");
      row.className = "vault-item";
      row.innerHTML = "<span class='mono'></span><button class='btn ghost'>打开</button>";
      row.children[0].textContent = a;
      row.children[1].onclick = () => { S.client.attach(a); $("unPw").value = ""; show("unlock"); };
      box.append(row);
    }
    show("pick");
  }

  // ---------- 创建：展示种子 → 校验备份 → 设密码并部署 ----------
  function createStep(n) {
    ["c1", "c2", "c3"].forEach((id, i) => $(id).classList.toggle("hidden", i !== n - 1));
    $("step").textContent = n;
  }
  function checkPw(pw, pw2) {
    if (pw.length < 10) throw new Error("密码至少 10 位");
    if (pw2 !== undefined && pw !== pw2) throw new Error("两次输入的密码不一致");
  }
  async function openDash() {
    $("log").replaceChildren();
    show("dash");
    await refresh();
    if ((S.client.loadState() || {}).pending) toast("检测到未确认交易，请点击「重发未确认交易」");
  }

  const MODE_CN = { ECDSA_ONLY: "仅 ECDSA", HYBRID: "混合", PQ_ONLY: "仅后量子" };
  const HINT = {
    ECDSA_ONLY: "当前只靠钱包签名，量子计算机破解私钥即可盗币。建议开启混合模式。",
    HYBRID: "每笔交易需要钱包签名 + 后量子签名。确认备份无误后可永久切换到仅后量子模式。",
    PQ_ONLY: "已完成迁移：只认后量子签名，钱包私钥泄露也无法动用资金。此状态不可逆。",
  };
  async function refresh() {
    const i = await S.client.info();
    $("dMode").textContent = MODE_CN[i.mode];
    $("dBal").textContent = Number(E.formatEther(i.balance)).toFixed(4) + " " + S.net.symbol;
    const va = explorerLink("address", i.vault);
    $("dAddr").replaceChildren(va || i.vault);
    $("dNonce").textContent = i.nonce;
    $("dKey").textContent = i.mode === "ECDSA_ONLY" ? "-" : "#" + i.keyIndex;
    $("dAddr").dataset.addr = i.vault;
    $("dSigner").textContent = i.ecdsaSigner;
    $("pendingBar").classList.toggle("hidden", !i.pending);
    const order = ["ECDSA_ONLY", "HYBRID", "PQ_ONLY"], at = order.indexOf(i.mode);
    document.querySelectorAll(".steps li").forEach((li, k) => {
      li.className = k === at ? "on" : k < at ? "done" : "";
    });
    $("modeHint").textContent = HINT[i.mode];
    renderModeBtns(i.mode);
    return i;
  }

  const opt = { confirm: confirmSign };
  /** 执行一笔金库交易并汇报结果 */
  async function runTx(label, fn) {
    const r = await fn();
    if (r && r.innerFailed) { toast(`${label}：内部调用失败（${r.reason}），密钥已自动轮换`, true); log(`${label} 内部调用失败`, r.hash); }
    else { toast(`${label} 成功`); log(`${label} 成功`, r && r.hash); }
    await refresh();
    return r;
  }
  function renderModeBtns(mode) {
    const defs = {
      ECDSA_ONLY: [["开启混合模式", "", () => S.client.enableHybrid(opt)]],
      HYBRID: [["回退到仅 ECDSA", "ghost", () => S.client.rollbackToEcdsa(opt)],
               ["永久切换到仅后量子", "danger", async () => {
                 if (!window.confirm("切换后不可逆，且只能用后量子种子动用资金。确定种子已离线备份？")) throw new Error("已取消");
                 return S.client.finalizePqOnly(opt);
               }]],
      PQ_ONLY: [],
    };
    const box = $("modeBtns");
    box.replaceChildren();
    for (const [label, cls, fn] of defs[mode]) {
      const b = document.createElement("button");
      b.className = "btn " + cls;
      b.textContent = label;
      action(b, () => runTx(label, fn));
      box.append(b);
    }
  }

  function parseAmount(s, decimals) {
    s = (s || "").trim();
    if (!/^\d+(\.\d+)?$/.test(s)) throw new Error("请输入有效数量");
    const v = E.parseUnits(s, decimals);
    if (v <= 0n) throw new Error("数量必须大于 0");
    return v;
  }
  function parseAddr(s, what) {
    try { return E.getAddress((s || "").trim()); } catch (_) { throw new Error(what + "格式不正确"); }
  }

  // ---------- 事件绑定 ----------
  action("connect", connect);
  document.querySelectorAll(".back").forEach((b) => b.addEventListener("click", renderPick));
  action("goCreate", async () => {
    S.seed = PQVault.newSeed();
    $("seedBox").textContent = S.seed;
    $("seedCheck").value = $("pw1").value = $("pw2").value = "";
    createStep(1);
    show("create");
  });
  action("goImport", async () => show("import"));
  action("c1next", async () => createStep(2));
  action("c2next", async () => {
    if ($("seedCheck").value.trim().toLowerCase() !== S.seed.slice(-8)) throw new Error("与种子末 8 位不一致，请重新核对备份");
    createStep(3);
  });
  action("deploy", async () => {
    checkPw($("pw1").value, $("pw2").value);
    toast("正在部署，请在钱包中确认…");
    const addr = await S.client.deploy(S.seed, $("pw1").value, { hybrid: $("hybridOn").checked });
    S.seed = null; // 种子已加密保存，内存里只留在 client 中
    $("seedBox").textContent = "";
    log("金库已部署", addr);
    await openDash();
  });
  action("doImport", async () => {
    checkPw($("impPw").value);
    const addr = parseAddr($("impAddr").value, "金库地址");
    await S.client.importVault(addr, $("impSeed").value.trim(), $("impPw").value);
    $("impSeed").value = $("impPw").value = "";
    await openDash();
  });
  action("doUnlock", async () => {
    await S.client.unlock($("unPw").value);
    $("unPw").value = "";
    await openDash();
  });
  action("doDeposit", async () => {
    const v = parseAmount($("depAmt").value, 18);
    await S.client.deposit(v);
    $("depAmt").value = "";
    toast("存入成功"); log(`存入 ${E.formatEther(v)} ${S.net.symbol}`);
    await refresh();
  });
  action("doSend", async () => {
    const to = parseAddr($("txTo").value, "收款地址");
    const tokenS = $("txToken").value.trim();
    if (tokenS) {
      const token = parseAddr(tokenS, "代币地址");
      const t = await S.client.tokenInfo(token);
      const amt = parseAmount($("txAmt").value, t.decimals);
      if (amt > t.balance) throw new Error(`金库 ${t.symbol} 余额不足`);
      await runTx(`转出 ${$("txAmt").value} ${t.symbol}`, () => S.client.sendToken(token, to, amt, opt));
    } else {
      const amt = parseAmount($("txAmt").value, 18);
      if (amt > (await S.client.info()).balance) throw new Error("金库余额不足");
      await runTx(`转出 ${$("txAmt").value}`, () => S.client.sendEth(to, amt, opt));
    }
    $("txAmt").value = "";
  });
  action("resend", async () => {
    const r = await S.client.resumePending();
    toast(r && r.synced ? "交易已上链，状态已同步" : "已重发同一笔交易（未重新签名）");
    log("重发未确认交易", r && r.hash);
    await refresh();
  });

  if (window.ethereum) {
    window.ethereum.on && window.ethereum.on("accountsChanged", () => location.reload());
    // 连接流程里我们自己切链，此时不刷新；之后用户在钱包里切链则刷新页面
    window.ethereum.on && window.ethereum.on("chainChanged", () => { if (!S.connecting) location.reload(); });
  } else {
    $("notice").textContent = "未检测到浏览器钱包。请安装 MetaMask 后刷新页面。";
    $("notice").classList.remove("hidden");
  }
  window.PQApp = { state: S, refresh }; // 供自动化测试读取
})();
