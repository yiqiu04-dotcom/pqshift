/* PQShift 官网：密钥实验室（公钥还原 / ECDSA / 后量子）与金库迁移沙盒 */
(function () {
  "use strict";
  const { $, esc, api, kv, busy, fail } = window.PQ;
  const L = (zh, en) => window.I18N.L(zh, en);
  const last = {};
  document.addEventListener("langchange", () => {
    if (last.rec) renderRec(last.rec);
    if (last.ec) renderEc(last.ec);
    if (last.pq) renderPq(last.pq);
  });
  const TX_TYPE = { 0: "Legacy", 1: "EIP-2930", 2: "EIP-1559", 3: "EIP-4844", 4: "EIP-7702" };
  const short = (h, n = 40) => (h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-n / 2)}  (${(h.length - 2) / 2} bytes)` : h);

  document.querySelectorAll("#keyTabs button").forEach((b) => (b.onclick = () => {
    document.querySelectorAll("#keyTabs button").forEach((x) => x.classList.toggle("on", x === b));
    ["kRecover", "kEcdsa", "kPq"].forEach((id) => $("#" + id).classList.toggle("hidden", id !== b.dataset.k));
  }));

  // ---------- 链上公钥还原 ----------
  $("#recBtn").onclick = async () => {
    const btn = $("#recBtn"), msg = $("#recMsg");
    const address = $("#recAddr").value.trim(), tx = $("#recTx").value.trim();
    if (!address && !tx) return fail(btn, msg, new Error(L("请填写地址或交易哈希", "Enter an address or a tx hash")));
    busy(btn, msg, L("recovering… 读取交易并执行 ecrecover", "recovering… fetching tx and running ecrecover")); $("#recOut").innerHTML = "";
    try {
      last.rec = await api("/api/recover", { chain: $("#recChain").value, address, tx });
      renderRec(last.rec);
      busy(btn, msg);
    } catch (e) { fail(btn, msg, e); }
  };
  function renderRec(p) {
      $("#recOut").innerHTML = kv([
        ["#", `01 · on-chain tx · ${p.chain} · block ${p.block} · ${TX_TYPE[p.tx_type] || p.tx_type}`],
        ["tx_hash", p.tx_hash, 1], ["signing_hash", p.signing_hash], ["v", p.v], ["r", p.r], ["s", p.s],
        ["#", "02 · ecrecover(signing_hash, v, r, s)"],
        ["X", p.x], ["Y", p.y], ["uncompressed", p.public_key, 1], ["compressed", p.public_key_compressed, 1],
        ["#", "03 · verify"], ["keccak(pk)[12:]", p.sender],
      ]) + `<div class="warn-line">${L("✓ 与发送方地址一致。该公钥已永久公开，量子计算机可用 Shor 算法从它解出私钥。",
        "✓ Matches the sender address. This public key is now permanently public; a quantum computer could solve for the private key with Shor's algorithm.")}</div>`;
  }

  // ---------- ECDSA：浏览器本地生成 ----------
  $("#ecBtn").onclick = () => {
    const { Wallet, SigningKey, hashMessage, computeAddress, keccak256, dataSlice } = window.ethers;
    const text = $("#ecMsg").value || "hello PQShift";
    const w = Wallet.createRandom();
    const pub = w.signingKey.publicKey;              // 0x04 || X || Y
    const sig = w.signingKey.sign(hashMessage(text));
    const rec = SigningKey.recoverPublicKey(hashMessage(text), sig);
    const ok = rec === pub && computeAddress(rec) === w.address;
    last.ec = { w, pub, sig, rec, ok, text, addrHash: keccak256(dataSlice(pub, 1)) };
    renderEc(last.ec);
  };
  function renderEc({ w, pub, sig, rec, ok, text, addrHash }) {
    $("#ecOut").innerHTML = kv([
      ["#", L("01 · private key  (随机 256 位，仅存在于此页面内存)", "01 · private key  (random 256-bit, lives only in this page's memory)")],
      ["private_key", w.privateKey, 1],
      ["#", L("02 · public key = private_key × G  (secp256k1 点乘)", "02 · public key = private_key × G  (secp256k1 point multiplication)")],
      ["uncompressed", pub, 1], ["compressed", w.signingKey.compressedPublicKey, 1],
      ["#", "03 · address = keccak256(X‖Y)[12:]"],
      ["keccak256(X‖Y)", addrHash], ["address", w.address, 1],
      ["#", `04 · sign("${text}")  →  ecrecover`],
      ["r", sig.r], ["s", sig.s], ["v", String(sig.v)], ["recovered_pk", rec],
    ]) + (ok
      ? `<div class="warn-line">${L("✓ 只凭消息和签名就还原出了完整公钥。这就是“发过交易 = 公钥暴露”的原因。",
          "✓ The full public key was recovered from just the message and signature. That is why \"sent a tx = public key exposed\".")}</div>`
      : `<div class="warn-line">${L("✗ 校验失败", "✗ verification failed")}</div>`);
  }

  // ---------- 后量子密钥 ----------
  $("#pqBtn").onclick = async () => {
    const btn = $("#pqBtn"), msg = $("#pqStatus");
    busy(btn, msg, L("generating… 派生密钥并签名", "generating… deriving keys and signing")); $("#pqOut").innerHTML = "";
    try {
      last.pq = await api("/api/keygen", { alg: $("#pqAlg").value, message: $("#pqMsg").value });
      renderPq(last.pq);
      busy(btn, msg);
    } catch (e) { fail(btn, msg, e); }
  };
  function renderPq(d) {
      $("#pqOut").innerHTML = `<div class="stats">
          <div class="stat"><b>${d.pk_bytes.toLocaleString()}</b><span>public key bytes</span></div>
          <div class="stat"><b>${d.sig_bytes.toLocaleString()}</b><span>signature bytes</span></div>
          <div class="stat"><b>${d.keygen_ms}</b><span>keygen ms</span></div>
          <div class="stat"><b>${d.sign_ms}</b><span>sign ms</span></div>
          <div class="stat"><b style="color:var(--acc)">${d.verified ? "PASS" : "FAIL"}</b><span>verify</span></div></div>` + kv([
        ["#", `${d.name} · ${d.standard} · ${d.family} · ${d.level}`],
        ["seed", d.seed, 1], ["public_key", short(d.public_key), d.public_key],
        [L("key_hash (登记到金库)", "key_hash (registered in vault)"), d.key_hash, 1], ["bep736_precompile", d.precompile],
        ["#", "sign(keccak256(message))"],
        ["message", d.message], ["digest", d.digest], ["signature", short(d.signature_preview, 60) + "…"],
        ["#", "verify"], ["verify(pk, digest, sig)", d.verified ? "true ✓" : "false ✗"],
        [L("篡改 1 bit 后再验签", "verify after flipping 1 bit"), d.tampered_rejected ? L("false ✓ 已拒绝", "false ✓ rejected") : "true ✗"],
      ]);
  }

  // ---------- 金库迁移沙盒 ----------
  const MODE_IDX = { ECDSA_ONLY: 0, HYBRID: 1, PQ_ONLY: 2 };
  const ERR = () => ({ BadEcdsaSignature: L("ECDSA 签名无效", "invalid ECDSA signature"),
    BadPqSignature: L("缺少有效的后量子签名", "missing a valid post-quantum signature") });
  const STEP_EN = {
    1: "Baseline: vault is ECDSA-only, admin withdraws 1 ETH normally",
    2: "Control: a wrong ECDSA key is rejected. But once a quantum attacker derives the admin key, this defense fails",
    3: "Migration step 1: register the post-quantum key, switch to HYBRID. Address and funds unchanged",
    4: "Hybrid mode: ECDSA + post-quantum dual-sign, withdraw 1 ETH, PQ key rotates automatically",
    5: "Security check: simulated quantum attacker holds the ECDSA key but no PQ signature → rejected",
    6: "Reversibility: if the PQ scheme fails, a dual-signed approval rolls back to ECDSA-only",
    7: "Re-enable hybrid mode (register a new post-quantum key)",
    8: "Migration step 2: switch to PQ-only, the old ECDSA key is retired",
    9: "Security check: the old ECDSA key (even if quantum-cracked) can no longer move the vault → rejected",
    10: "PQ-only mode: withdraw 1 ETH with a post-quantum signature only",
  };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let migSteps = null;
  function stepEl(s) {
    const st = s.state, el = document.createElement("div");
    el.className = "step " + (s.ok ? "pass" : "block");
    const res = s.ok ? `✓ executed · gas ${Number(s.detail).toLocaleString()}` : `✗ reverted · ${ERR()[s.detail] || s.detail}`;
    const desc = I18N.lang === "en" ? STEP_EN[s.step] || s.desc : s.desc;
    el.innerHTML = `<div class="n">#${esc(s.step)}</div><div>${esc(desc)}<div class="r">${esc(res)}${s.as_expected ? "" : L("  ⚠ 与预期不符", "  ⚠ unexpected")}</div></div>
      <div class="m">${esc(st.mode)}</div><div class="bal">${esc(st.balance)} ETH · nonce ${esc(st.nonce)}</div>`;
    return el;
  }
  function migSummary(steps) {
    const allOk = steps.every((s) => s.as_expected), n = steps.length, v = esc(steps.at(-1).state.vault);
    return `<div class="${allOk ? "ok-line" : "warn-line"}">${allOk ? L(`✓ ${n}/${n} 步结果符合预期`, `✓ ${n}/${n} steps as expected`) : L("✗ 有步骤与预期不符", "✗ some steps were unexpected")} · vault ${v} ${L("地址全程未变", "address never changed")}</div>`;
  }
  document.addEventListener("langchange", () => {
    if (!migSteps) return;
    const out = $("#migOut"); out.innerHTML = "";
    migSteps.forEach((s) => out.append(stepEl(s)));
    out.insertAdjacentHTML("beforeend", migSummary(migSteps));
  });
  $("#migBtn").onclick = async () => {
    const btn = $("#migBtn"), msg = $("#migMsg"), out = $("#migOut");
    busy(btn, msg, L("compiling… 编译合约并部署到本地链（首次需下载 solc）", "compiling… building contracts and deploying to a local chain (first run downloads solc)"));
    out.innerHTML = ""; migSteps = null;
    try {
      const { steps } = await api("/api/migrate", {});
      msg.textContent = "";
      for (const s of steps) {
        out.append(stepEl(s));
        [0, 1, 2].forEach((i) => ($("#p" + i).style.color = i === MODE_IDX[s.state.mode] ? "var(--acc)" : ""));
        await sleep(380);
      }
      migSteps = steps;
      out.insertAdjacentHTML("beforeend", migSummary(steps));
      btn.disabled = false;
    } catch (e) { fail(btn, msg, e); }
  };
})();
