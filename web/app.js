/* PQShift 金库管理界面。钱包走 EIP-1193（window.ethereum），种子只在本地加密保存。 */
(function () {
  "use strict";
  const E = window.ethers;
  const $ = (id) => document.getElementById(id);
  const SECTIONS = ["welcome", "pick", "create", "import", "unlock", "dash"];
  const S = { client: null, artifact: null, seed: null, busy: false, net: null };
  const L = (zh, en) => window.I18N.L(zh, en);

  // 支持的网络。chainIdHex 用于 wallet_switchEthereumChain / wallet_addEthereumChain
  const NETWORKS = {
    56: { name: "BNB Smart Chain Mainnet", symbol: "BNB", mainnet: true, explorer: "https://bscscan.com",
          rpc: ["https://bsc-dataseed.bnbchain.org", "https://bsc-rpc.publicnode.com"] },
    97: { name: "BNB Smart Chain Testnet", symbol: "tBNB", mainnet: false, explorer: "https://testnet.bscscan.com",
          rpc: ["https://data-seed-prebsc-1-s1.bnbchain.org:8545", "https://bsc-testnet-rpc.publicnode.com"] },
  };
  const LOCAL = { name: "Local devnet", symbol: "ETH", mainnet: false, explorer: null };
  const netLabel = (n) => n === LOCAL ? L("本地开发链", "Local devnet") : n.mainnet ? L("BSC 主网", "BSC Mainnet") : L("BSC 测试网", "BSC Testnet");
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
      if (x.code === 4001 || x.code === "ACTION_REJECTED") return L("你在钱包中拒绝了请求", "You rejected the request in your wallet");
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
        log(L("失败：", "Failed: ") + errMsg(e));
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
    $("cfTitle").textContent = L("确认签名", "Confirm signature");
    const rows = [[L("模式", "Mode"), mode], [L("目标", "Target"), self ? L("金库自身（管理操作）", "the vault itself (admin op)") : to],
                  [L("金额", "Amount"), E.formatEther(value) + " " + S.net.symbol],
                  [L("调用数据", "Calldata"), data === "0x" ? L("无", "none") : data.slice(0, 10) + "…"],
                  [L("内部 gas 预算", "Inner gas budget"), callGas.toLocaleString()]];
    const body = $("cfBody");
    body.replaceChildren(...rows.map(([k, v]) => {
      const p = document.createElement("p");
      p.innerHTML = "<span class='mute'></span> <span class='mono'></span>";
      p.children[0].textContent = k + L("：", ": ");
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
    if (!window.ethereum) throw new Error(L("未检测到钱包，请安装 MetaMask 等浏览器钱包", "No wallet detected. Install MetaMask or another browser wallet"));
    await window.ethereum.request({ method: "eth_requestAccounts" });
    const want = Number($("netSel").value);
    let cur = Number(await window.ethereum.request({ method: "eth_chainId" }));
    if (want && cur !== want) {
      S.connecting = true;
      try { await switchChain(want); } finally { setTimeout(() => (S.connecting = false), 1500); }
      cur = Number(await window.ethereum.request({ method: "eth_chainId" }));
      if (cur !== want) throw new Error(L("钱包没有切换到所选网络", "The wallet did not switch to the selected network"));
    }
    const net = netOf(cur);
    if (!net) throw new Error(L(`当前钱包网络（链 ${cur}）不受支持，请选择 BSC 主网或测试网`, `Wallet network (chain ${cur}) is not supported. Choose BSC mainnet or testnet`));
    if (net.mainnet && localStorage.getItem("pqshift:mainnetAck") !== "1") {
      const ok = window.confirm(L("你正在连接 BSC 主网，会使用真实 BNB。\n\n本合约尚未经过第三方安全审计，可能存在导致资金损失的漏洞。" +
        "请只存入你能承受全部损失的小额资金。\n\n确定继续？",
        "You are connecting to BSC mainnet with real BNB.\n\nThis contract has not been third-party audited and may contain bugs that lose funds. " +
        "Only deposit small amounts you can afford to lose entirely.\n\nContinue?"));
      if (!ok) throw new Error(L("已取消连接主网", "Mainnet connection cancelled"));
      localStorage.setItem("pqshift:mainnetAck", "1");
    }
    // 切链后必须新建 provider，否则 ethers 会报 network changed
    const provider = new E.BrowserProvider(window.ethereum, "any");
    const signer = await provider.getSigner();
    S.artifact = S.artifact || (await (await fetch("vault-artifact.json")).json());
    S.client = await new PQVault.VaultClient({ provider, signer, artifact: S.artifact }).init();
    S.net = net;
    S.provider = provider;
    renderConn();
    renderPick();
    loadWallet().catch((e) => toast(L("读取钱包资产失败：", "Failed to load wallet assets: ") + errMsg(e), true));
  }
  function renderConn() {
    const net = S.net;
    if (!net || !S.client) return;
    $("acct").textContent = `${short(S.client.account)} · ${netLabel(net)}`;
    $("connect").textContent = L("已连接", "Connected");
    $("netBanner").textContent = net.mainnet ? L("⚠ 主网 · 真实资金 · 合约未审计", "⚠ MAINNET · real funds · unaudited contract")
      : net === LOCAL ? L("本地开发链", "Local devnet") : L("测试网 · 测试币无价值", "TESTNET · test coins have no value");
    $("netBanner").className = "netbanner " + (net.mainnet ? "main" : "test");
  }

  // ---------- 钱包面板：地址 + 原生币 + 常用/自定义代币余额 ----------
  const ERC20_RO = ["function balanceOf(address) view returns (uint256)", "function decimals() view returns (uint8)",
                    "function symbol() view returns (string)"];
  // 主网常用代币（BSC 官方 Peg 合约）。测试网只显示用户自己添加的代币
  const DEFAULT_TOKENS = {
    56: ["0x55d398326f99059fF775485246999027B3197955", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
         "0xe9e7CEA3DedcA5984780Bafc599bD69ADd087D56", "0x2170Ed0880ac9A755fd29B2688956BD959F933F8",
         "0x7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c"],
  };
  const tokKey = () => `pqshift:tokens:${S.client.chainId}`;
  const customTokens = () => { try { return JSON.parse(localStorage.getItem(tokKey())) || []; } catch (_) { return []; } };
  const fmtAmt = (v, d) => {
    const n = Number(E.formatUnits(v, d));
    return n === 0 ? "0" : n < 0.0001 ? "<0.0001" : n.toLocaleString(undefined, { maximumFractionDigits: 4 });
  };
  async function readToken(addr) {
    const c = new E.Contract(addr, ERC20_RO, S.provider);
    const [bal, dec, sym] = await Promise.all([c.balanceOf(S.client.account), c.decimals(), c.symbol().catch(() => "?")]);
    return { addr, bal, dec: Number(dec), sym: String(sym).slice(0, 16) };
  }
  function assetRow(sym, addr, amount, removable) {
    const tr = document.createElement("tr");
    for (const v of [sym, null, amount]) { const td = document.createElement("td"); if (v !== null) td.textContent = v; tr.append(td); }
    tr.children[1].append(addr ? (explorerLink("token", addr) || short(addr)) : L("原生币", "native"));
    const td = document.createElement("td");
    if (removable) {
      const b = document.createElement("button");
      b.className = "btn ghost sm"; b.type = "button"; b.textContent = "×"; b.title = L("移除", "Remove");
      b.onclick = () => { localStorage.setItem(tokKey(), JSON.stringify(customTokens().filter((t) => t !== addr))); loadWallet(); };
      td.append(b);
    }
    tr.append(td);
    return tr;
  }
  let walletSeq = 0;
  async function loadWallet() {
    if (!S.client || !S.provider) return;
    const seq = ++walletSeq, acct = S.client.account;
    $("wallet").classList.remove("hidden");
    $("wAddr").textContent = acct;
    $("wLink").replaceChildren(explorerLink("address", acct) || "");
    const body = $("wAssets");
    body.replaceChildren(assetRow("…", null, L("读取中", "loading"), false));
    const defaults = DEFAULT_TOKENS[S.client.chainId] || [], custom = customTokens();
    const [native, ...toks] = await Promise.all([S.provider.getBalance(acct),
      ...[...defaults, ...custom].map((a) => readToken(a).catch(() => null))]);
    if (seq !== walletSeq) return; // 期间又触发了刷新
    const rows = [assetRow(S.net.symbol, null, fmtAmt(native, 18), false)];
    toks.forEach((t, k) => {
      const isCustom = k >= defaults.length;
      if (t && (isCustom || t.bal > 0n)) rows.push(assetRow(t.sym, t.addr, fmtAmt(t.bal, t.dec), isCustom));
      else if (!t && isCustom) rows.push(assetRow("?", custom[k - defaults.length], L("读取失败", "read failed"), true));
    });
    body.replaceChildren(...rows);
  }

  function renderPick() {
    S.client.lock();
    const list = S.client.knownVaults();
    const box = $("known");
    box.replaceChildren();
    if (!list.length) box.innerHTML = `<p class='mute'>${L("本设备上还没有金库。", "No vaults on this device yet.")}</p>`;
    for (const a of list) {
      const row = document.createElement("div");
      row.className = "vault-item";
      row.innerHTML = `<span class='mono'></span><button class='btn ghost'>${L("打开", "Open")}</button>`;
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
    if (pw.length < 10) throw new Error(L("密码至少 10 位", "Password must be at least 10 characters"));
    if (pw2 !== undefined && pw !== pw2) throw new Error(L("两次输入的密码不一致", "Passwords do not match"));
  }
  async function openDash() {
    $("log").replaceChildren();
    show("dash");
    await refresh();
    if ((S.client.loadState() || {}).pending) toast(L("检测到未确认交易，请点击「重发未确认交易」", "Unconfirmed tx detected. Click \"Resend pending tx\""));
  }

  const MODE_NAME = () => ({ ECDSA_ONLY: L("仅 ECDSA", "ECDSA only"), HYBRID: L("混合", "Hybrid"), PQ_ONLY: L("仅后量子", "PQ only") });
  const HINT = () => ({
    ECDSA_ONLY: L("当前只靠钱包签名，量子计算机破解私钥即可盗币。建议开启混合模式。",
      "Protected by the wallet signature only; a quantum computer that cracks the key can steal funds. Enable hybrid mode."),
    HYBRID: L("每笔交易需要钱包签名 + 后量子签名。确认备份无误后可永久切换到仅后量子模式。",
      "Every tx needs a wallet signature + a post-quantum signature. Once your backup is verified, switch permanently to PQ-only."),
    PQ_ONLY: L("已完成迁移：只认后量子签名，钱包私钥泄露也无法动用资金。此状态不可逆。",
      "Migration complete: only post-quantum signatures are accepted; a leaked wallet key can't move funds. This is irreversible."),
  });
  let lastInfo = null;
  async function refresh() {
    const i = await S.client.info();
    lastInfo = i;
    $("dMode").textContent = MODE_NAME()[i.mode];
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
    $("modeHint").textContent = HINT()[i.mode];
    renderModeBtns(i.mode);
    loadWallet().catch(() => {}); // 存入/部署/gas 都会改变钱包余额
    return i;
  }

  const opt = { confirm: confirmSign };
  /** 执行一笔金库交易并汇报结果 */
  async function runTx(label, fn) {
    const r = await fn();
    if (r && r.innerFailed) {
      toast(L(`${label}：内部调用失败（${r.reason}），密钥已自动轮换`, `${label}: inner call failed (${r.reason}), key rotated automatically`), true);
      log(L(`${label} 内部调用失败`, `${label} inner call failed`), r.hash);
    } else { toast(L(`${label} 成功`, `${label} succeeded`)); log(L(`${label} 成功`, `${label} succeeded`), r && r.hash); }
    await refresh();
    return r;
  }
  function renderModeBtns(mode) {
    const defs = {
      ECDSA_ONLY: [[L("开启混合模式", "Enable hybrid mode"), "", () => S.client.enableHybrid(opt)]],
      HYBRID: [[L("回退到仅 ECDSA", "Roll back to ECDSA only"), "ghost", () => S.client.rollbackToEcdsa(opt)],
               [L("永久切换到仅后量子", "Switch permanently to PQ only"), "danger", async () => {
                 if (!window.confirm(L("切换后不可逆，且只能用后量子种子动用资金。确定种子已离线备份？",
                   "This is irreversible and funds can then only be moved with the post-quantum seed. Is your seed backed up offline?"))) throw new Error(L("已取消", "Cancelled"));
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
    if (!/^\d+(\.\d+)?$/.test(s)) throw new Error(L("请输入有效数量", "Enter a valid amount"));
    const v = E.parseUnits(s, decimals);
    if (v <= 0n) throw new Error(L("数量必须大于 0", "Amount must be greater than 0"));
    return v;
  }
  function parseAddr(s, what) {
    try { return E.getAddress((s || "").trim()); } catch (_) { throw new Error(what + L("格式不正确", " is invalid")); }
  }

  // ---------- 事件绑定 ----------
  action("connect", connect);
  action("welcomeConnect", connect);
  $("wRefresh").addEventListener("click", () => loadWallet().catch((e) => toast(errMsg(e), true)));
  $("wCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(S.client.account); toast(L("地址已复制", "Address copied")); }
    catch (_) { toast(L("复制失败，请手动选择地址", "Copy failed, select the address manually"), true); }
  });
  $("wAdd").addEventListener("click", async () => {
    try {
      const a = parseAddr($("wToken").value, L("代币地址", "Token address"));
      const list = customTokens();
      if (list.includes(a) || (DEFAULT_TOKENS[S.client.chainId] || []).includes(a)) throw new Error(L("该代币已在列表中", "Token already listed"));
      const t = await readToken(a).catch(() => { throw new Error(L("读取失败：不是当前网络上的 ERC-20 合约", "Read failed: not an ERC-20 contract on this network")); });
      localStorage.setItem(tokKey(), JSON.stringify([...list, a]));
      $("wToken").value = "";
      toast(L(`已添加 ${t.sym}`, `Added ${t.sym}`));
      await loadWallet();
    } catch (e) { toast(errMsg(e), true); }
  });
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
    if ($("seedCheck").value.trim().toLowerCase() !== S.seed.slice(-8)) throw new Error(L("与种子末 8 位不一致，请重新核对备份", "Doesn't match the last 8 characters of the seed. Check your backup"));
    createStep(3);
  });
  action("deploy", async () => {
    checkPw($("pw1").value, $("pw2").value);
    toast(L("正在部署，请在钱包中确认…", "Deploying, confirm in your wallet…"));
    const addr = await S.client.deploy(S.seed, $("pw1").value, { hybrid: $("hybridOn").checked });
    S.seed = null; // 种子已加密保存，内存里只留在 client 中
    $("seedBox").textContent = "";
    log(L("金库已部署", "Vault deployed"), addr);
    await openDash();
  });
  action("doImport", async () => {
    checkPw($("impPw").value);
    const addr = parseAddr($("impAddr").value, L("金库地址", "Vault address"));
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
    toast(L("存入成功", "Deposit succeeded")); log(L("存入 ", "Deposited ") + `${E.formatEther(v)} ${S.net.symbol}`);
    await refresh();
  });
  action("doSend", async () => {
    const to = parseAddr($("txTo").value, L("收款地址", "Recipient address"));
    const tokenS = $("txToken").value.trim();
    if (tokenS) {
      const token = parseAddr(tokenS, L("代币地址", "Token address"));
      const t = await S.client.tokenInfo(token);
      const amt = parseAmount($("txAmt").value, t.decimals);
      if (amt > t.balance) throw new Error(L(`金库 ${t.symbol} 余额不足`, `Insufficient vault ${t.symbol} balance`));
      await runTx(L("转出 ", "Send ") + `${$("txAmt").value} ${t.symbol}`, () => S.client.sendToken(token, to, amt, opt));
    } else {
      const amt = parseAmount($("txAmt").value, 18);
      if (amt > (await S.client.info()).balance) throw new Error(L("金库余额不足", "Insufficient vault balance"));
      await runTx(L("转出 ", "Send ") + $("txAmt").value, () => S.client.sendEth(to, amt, opt));
    }
    $("txAmt").value = "";
  });
  action("resend", async () => {
    const r = await S.client.resumePending();
    toast(r && r.synced ? L("交易已上链，状态已同步", "Tx is on-chain, state synced") : L("已重发同一笔交易（未重新签名）", "Rebroadcast the same tx (not re-signed)"));
    log(L("重发未确认交易", "Resent pending tx"), r && r.hash);
    await refresh();
  });

  if (window.ethereum) {
    window.ethereum.on && window.ethereum.on("accountsChanged", () => location.reload());
    // 连接流程里我们自己切链，此时不刷新；之后用户在钱包里切链则刷新页面
    window.ethereum.on && window.ethereum.on("chainChanged", () => { if (!S.connecting) location.reload(); });
  } else {
    const setNotice = () => ($("notice").textContent = L("未检测到浏览器钱包。请安装 MetaMask 后刷新页面。",
      "No browser wallet detected. Install MetaMask and reload the page."));
    setNotice();
    document.addEventListener("langchange", setNotice);
    $("notice").classList.remove("hidden");
  }
  // 切换语言后重绘动态内容（静态文本由 i18n.js 处理）
  document.addEventListener("langchange", () => {
    renderConn();
    loadWallet().catch(() => {});
    if (S.client && !$("pick").classList.contains("hidden")) renderPick();
    if (lastInfo && !$("dash").classList.contains("hidden")) {
      $("dMode").textContent = MODE_NAME()[lastInfo.mode];
      $("modeHint").textContent = HINT()[lastInfo.mode];
      renderModeBtns(lastInfo.mode);
    }
  });
  window.PQApp = { state: S, refresh }; // 供自动化测试读取
})();
