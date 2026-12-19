/* PQShift 官网：公共工具、终端动画、地址风险扫描 */
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  async function api(path, body) {
    const r = await fetch(path, { method: body ? "POST" : "GET", headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
    if (!r.ok) throw new Error(j.error || r.status);
    return j;
  }
  /** 键值表：rows = [[key, value, copyable] | ["#", 标题]] */
  function kv(rows) {
    return `<div class="kv">${rows.map(([k, v, c]) => k === "#"
      ? `<div class="h">${esc(v)}</div>`
      : `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="${c ? "cp" : ""}" ${c ? `data-v="${esc(c === 1 ? v : c)}"` : ""}>${c ? "copy" : ""}</div>`).join("")}</div>`;
  }
  function busy(btn, msgEl, text) {
    btn.disabled = !!text; msgEl.classList.remove("err"); msgEl.textContent = text || "";
  }
  function fail(btn, msgEl, e) {
    btn.disabled = false; msgEl.classList.add("err"); msgEl.textContent = "✗ " + e.message;
  }
  window.PQ = { $, esc, api, kv, busy, fail };

  document.addEventListener("click", (e) => {
    const t = e.target.closest(".cp[data-v]");
    if (!t) return;
    navigator.clipboard.writeText(t.dataset.v).then(() => { t.textContent = "copied"; setTimeout(() => (t.textContent = "copy"), 1200); });
  });

  // ---------- Hero 终端动画 ----------
  const LINES = [
    ["$ ", "c-p", "pqshift scan 0xA11c…e5F2 --chain bsc   # example"],
    ["", "c-d", "→ kind=EOA  nonce>0  balance>0"],
    ["", "c-d", "→ ecrecover(first_tx) = 04‖X‖Y"],
    ["", "c-r", "✗ RISK CRITICAL  public key exposed on-chain"],
    ["", "", ""],
    ["$ ", "c-p", "pqshift vault deploy --mode HYBRID --pq ml-dsa-65"],
    ["", "c-d", "→ HybridVault 0x7C1e…a90B  pqKeyHash=keccak(pk)"],
    ["", "c-k", "✓ ECDSA  ✓ ML-DSA-65 @0x71   gas ≈ 238k"],
    ["", "", ""],
    ["$ ", "c-p", "pqshift vault upgrade --to PQ_ONLY"],
    ["", "c-y", "✓ mode=PQ_ONLY  address unchanged  quantum-safe"],
  ];
  async function typeHero() {
    const el = $("#heroTerm"); if (!el) return;
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    let html = "";
    for (const [prompt, cls, text] of LINES) {
      const head = prompt ? `<span class="c-p">${prompt}</span>` : "";
      if (prompt) {
        for (let i = 1; i <= text.length; i++) {
          el.innerHTML = html + head + `<span class="${cls}">${esc(text.slice(0, i))}</span><span class="cursor"></span>`;
          await sleep(18);
        }
      }
      html += head + `<span class="${cls}">${esc(text)}</span>\n`;
      el.innerHTML = html + `<span class="cursor"></span>`;
      await sleep(prompt ? 320 : 140);
    }
  }
  typeHero();

  // ---------- 地址风险扫描 ----------
  const L = (zh, en) => window.I18N.L(zh, en);
  const RISK_ZH = { critical: "严重", high: "高", medium: "中", low: "低", info: "信息" };
  const RISK = new Proxy(RISK_ZH, { get: (o, k) => (window.I18N.lang === "en" ? k : o[k]) });
  const SCORE = { critical: 95, high: 75, medium: 50, low: 12, info: 0 };
  const COLOR = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--info)" };
  const KIND = { eoa: "EOA", eip7702: "EIP-7702", safe: "Safe", contract: "Contract" };
  const advice = (r) => ({
    critical: L("立即把资产转入 HybridVault，并启用混合双签。", "Move assets into a HybridVault now and enable hybrid dual-signing."),
    high: L("公钥已暴露但无余额：不要再往这个地址存资产。", "Public key exposed but no balance: stop sending assets to this address."),
    medium: L("部分签名人已暴露：轮换已暴露的签名人。", "Some signers are exposed: rotate the exposed signers."),
    low: L("公钥未暴露：保持只收款不发交易，或直接用金库。", "Public key not exposed: only receive, never send, or use a vault."),
    info: L("合约账户，没有私钥可被破解。", "Contract account, there is no private key to crack."),
  })[r] || "";
  // 后端理由是中文，英文模式下按结构化字段重建
  function reason(f) {
    if (window.I18N.lang !== "en") return f.reason;
    if (f.kind === "contract") return "Plain contract with no private key; review its owner/admin permissions manually.";
    if (f.kind === "safe") {
      const n = f.exposed_owners, t = f.owners.length, th = f.threshold;
      if (n >= th) return `${n}/${t} signer public keys exposed, reaching the ${th}-of-${t} threshold. A quantum attacker could move the vault directly.`;
      if (n > 0) return `${n}/${t} signer public keys exposed, below the ${th}-of-${t} threshold.`;
      return "No signer public key is exposed.";
    }
    return f.nonce > 0
      ? `Sent ${f.nonce} transaction(s). The public key can be recovered from signatures, and a quantum computer could derive the private key from it.`
      : "Never sent a transaction. Only the public-key hash is on-chain; it becomes exposed on the first signature.";
  }

  api("/api/chains").then((c) => {
    const opts = Object.entries(c).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("");
    $("#chain").innerHTML = opts; $("#recChain").innerHTML = opts;
  }).catch(() => {});

  function finding(f, child) {
    const p = f.pubkey;
    const n = f.kind === "safe"
      ? L(`${f.exposed_owners}/${f.owners.length} 签名人暴露 · 门限 ${f.threshold}`, `${f.exposed_owners}/${f.owners.length} signers exposed · threshold ${f.threshold}`)
      : `nonce ${f.nonce}`;
    let extra = "";
    if (p) {
      extra = `<div class="out">${kv([
        ["#", `ecrecover · tx ${p.tx_hash}`],
        ["X", p.x], ["Y", p.y], ["compressed", p.public_key_compressed, 1],
        ["keccak(pk)[12:]", p.sender + "  ✓ match"],
      ])}</div>`;
    } else if (f.exposed && f.pubkey_error) {
      extra = `<div class="why">${L("公钥未还原：", "Public key not recovered: ")}${esc(f.pubkey_error)}</div>`;
    }
    return `<div class="res ${esc(f.risk)}${child ? " child" : ""}">
      <div class="res-top"><span class="addr">${child ? "└ " : ""}${esc(f.address)}</span>
        <span class="tag kind">${KIND[f.kind] || esc(f.kind)}${f.safe_version ? " v" + esc(f.safe_version) : ""}</span>
        <span class="mono mute" style="font-size:12px">${esc(n)} · ${Number(f.balance).toFixed(4)}</span>
        <span class="meter"><i style="width:${SCORE[f.risk] ?? 0}%;background:${COLOR[f.risk]}"></i></span>
        <span class="tag ${esc(f.risk)}">${RISK[f.risk] || esc(f.risk)}</span></div>
      <div class="why">${esc(reason(f))}${child ? "" : ` <span class="acc">→ ${esc(advice(f.risk))}</span>`}</div>${extra}</div>`;
  }

  let lastScan = null;
  function renderScan(d) {
    const s = d.summary.by_risk;
    $("#scanOut").innerHTML = `<div class="stats">${Object.keys(RISK_ZH).map((k) =>
      `<div class="stat"><b style="color:${COLOR[k]}">${s[k]}</b><span>${k}${window.I18N.lang === "en" ? "" : " · " + RISK_ZH[k]}</span></div>`).join("")}</div>
      <p class="mono mute" style="font-size:12px">${esc(d.chain)} · ${d.summary.total} scanned · ${d.summary.exposed} exposed</p>
      ${d.findings.map((f) => finding(f) + (f.owners || []).map((o) => finding(o, true)).join("")).join("")}`;
  }
  document.addEventListener("langchange", () => lastScan && renderScan(lastScan));

  $("#scanBtn").onclick = async () => {
    const btn = $("#scanBtn"), msg = $("#scanMsg");
    const addresses = $("#addrs").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!addresses.length) return fail(btn, msg, new Error(L("请输入至少一个地址", "Enter at least one address")));
    busy(btn, msg, L("scanning… 正在读取链上数据", "scanning… reading chain data")); $("#scanOut").innerHTML = "";
    try {
      lastScan = await api("/api/scan", { chain: $("#chain").value, addresses });
      renderScan(lastScan);
      busy(btn, msg);
    } catch (e) { fail(btn, msg, e); }
  };
})();
