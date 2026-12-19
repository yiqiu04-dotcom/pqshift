/* PQShift 浏览器金库客户端（非托管）。依赖全局 ethers v6 与 PQLamport。
 * 安全要点（与 pqshift/live.py 一致）：
 *  - 种子用密码加密（PBKDF2-SHA256 60 万次 + AES-GCM）存在本地，明文只在内存里
 *  - 一次性密钥签名前先以金库身份模拟内部调用，失败就不签
 *  - 已签交易先落盘再广播；之后只能重发同一份 calldata，绝不用同一把密钥签第二次
 *  - 用过的密钥序号单调递增记录，状态丢失时从链上序号往后取 */
(function (root) {
  "use strict";
  const E = root.ethers;
  const { LamportKey, verify } = root.PQLamport;
  const MODES = ["ECDSA_ONLY", "HYBRID", "PQ_ONLY"];
  const ZERO32 = E.ZeroHash;
  const ZEROS = Array(256).fill(ZERO32);
  const ERC20 = ["function transfer(address,uint256) returns (bool)", "function decimals() view returns (uint8)",
                 "function balanceOf(address) view returns (uint256)", "function symbol() view returns (string)"];
  const PBKDF2_ITER = 600000;
  const b64 = (u8) => btoa(String.fromCharCode(...u8));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  async function aesKey(password, salt) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: PBKDF2_ITER, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function encryptSeed(seedHex, password) {
    if (!password || password.length < 10) throw new Error("密码至少 10 位");
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(password, salt), E.getBytes(seedHex));
    return { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
  }
  async function decryptSeed(enc, password) {
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(enc.iv) },
        await aesKey(password, unb64(enc.salt)), unb64(enc.ct));
      return E.hexlify(new Uint8Array(pt));
    } catch (_) { throw new Error("密码错误或备份已损坏"); }
  }
  const newSeed = () => E.hexlify(crypto.getRandomValues(new Uint8Array(32)));

  class VaultClient {
    constructor({ provider, signer, artifact, storage = root.localStorage }) {
      Object.assign(this, { provider, signer, artifact, storage, seed: null, vault: null });
    }
    async init(address) {
      this.chainId = Number((await this.provider.getNetwork()).chainId);
      this.account = await this.signer.getAddress();
      if (address) this.attach(address);
      return this;
    }
    attach(address) {
      this.vault = new E.Contract(E.getAddress(address), this.artifact.abi, this.signer);
    }
    _key(addr) { return `pqshift:${this.chainId}:${(addr || this.vault.target).toLowerCase()}`; }
    loadState(addr) { return JSON.parse(this.storage.getItem(this._key(addr)) || "null"); }
    saveState(st, addr) { this.storage.setItem(this._key(addr), JSON.stringify(st)); }
    knownVaults() {
      const p = `pqshift:${this.chainId}:`, out = [];
      for (let i = 0; i < this.storage.length; i++) {
        const k = this.storage.key(i);
        if (k.startsWith(p)) out.push(E.getAddress(k.slice(p.length)));
      }
      return out;
    }
    async unlock(password) { this.seed = await decryptSeed(this.loadState().enc, password); return true; }
    lock() { this.seed = null; }
    _needSeed() { if (!this.seed) throw new Error("请先输入密码解锁后量子种子"); return this.seed; }

    /** 导入备份：已有金库 + 种子，在本设备重建加密状态 */
    async importVault(address, seedHex, password) {
      if (E.getBytes(seedHex).length !== 32) throw new Error("种子必须是 32 字节十六进制");
      this.attach(address);
      this.seed = seedHex;
      const st = this.loadState() || { pending: null, used: [], registered: -1, index: 0 };
      st.enc = await encryptSeed(seedHex, password);
      this.saveState(st);
      await this.currentPqIndex(); // 校验种子与链上公钥匹配
      return this.vault.target;
    }

    /** 部署金库。hybrid=true 时直接登记第 0 把后量子公钥，以混合模式上线 */
    async deploy(seedHex, password, { hybrid = true } = {}) {
      const enc = await encryptSeed(seedHex, password);
      const first = hybrid ? LamportKey.derive(seedHex, 0).keyHash : ZERO32;
      const f = new E.ContractFactory(this.artifact.abi, this.artifact.bytecode, this.signer);
      const c = await f.deploy(this.account, first);
      await c.waitForDeployment();
      const addr = await c.getAddress();
      this.saveState({ enc, pending: null, used: [], registered: hybrid ? 0 : -1, index: 0 }, addr);
      this.attach(addr);
      this.seed = seedHex;
      return addr;
    }

    async deposit(amountWei) {
      const tx = await this.signer.sendTransaction({ to: this.vault.target, value: amountWei });
      return tx.wait();
    }

    async info() {
      const v = this.vault, st = this.loadState() || {};
      const [mode, signer, pq, nonce, bal] = await Promise.all([v.mode(), v.ecdsaSigner(), v.pqKeyHash(),
        v.nonce(), this.provider.getBalance(v.target)]);
      return { vault: v.target, chainId: this.chainId, mode: MODES[Number(mode)], ecdsaSigner: signer,
               pqKeyHash: pq, nonce: Number(nonce), balance: bal, pending: !!st.pending,
               pendingTx: st.pending ? st.pending.txHash || null : null, keyIndex: st.index ?? 0 };
    }

    /** 链上 pqKeyHash 对应种子的第几把密钥（只在本地记录附近搜索） */
    async currentPqIndex() {
      const onchain = (await this.vault.pqKeyHash()).toLowerCase();
      if (onchain === ZERO32) return -1;
      const seed = this._needSeed(), st = this.loadState() || {};
      const hi = Math.max(st.registered ?? 0, ...(st.used || []), 0) + 64;
      const order = [...Array(hi + 1).keys()].sort((a, b) => Math.abs(a - (st.index || 0)) - Math.abs(b - (st.index || 0)));
      for (const i of order) if (LamportKey.derive(seed, i).keyHash === onchain) return i;
      throw new Error("链上的后量子公钥与本地种子不匹配，请确认导入的是这个金库的种子");
    }

    /** 签名前以金库身份模拟内部调用；返回写进签名的 callGas */
    async precheck(to, value, data) {
      let est;
      try {
        est = await this.provider.estimateGas({ from: this.vault.target, to, value, data });
      } catch (e) {
        // 转出全部余额时，部分节点会按「金库自己付 gas」估算而报余额不足。
        // 金库不付 gas（由外层交易发起人付），所以给普通地址的纯转账直接按 21000 计。
        const plain = data === "0x" && value <= (await this.provider.getBalance(this.vault.target))
          && (await this.provider.getCode(to)) === "0x";
        if (!plain) throw new Error("模拟执行失败，未签名（一次性密钥未消耗）：" + (e.shortMessage || e.message));
        est = 21000n;
      }
      return Math.max(Math.ceil(Number(est) * 1.5) + 30000, 60000);
    }

    nextUnusedIndex(st, cur) {
      return Math.max(-1, st.registered ?? -1, cur, ...(st.used || [])) + 1;
    }

    /** 按当前模式签名并执行一笔金库交易。registerIndex：本笔会登记的后量子密钥序号（enableHybrid 用） */
    async execute(to, value, data = "0x", { registerIndex = null, confirm = async () => true } = {}) {
      let st = this.loadState() || { pending: null, used: [], registered: -1, index: 0 };
      if (st.pending) throw new Error("有未确认的交易，请先点击「重发未确认交易」");
      to = E.getAddress(to);
      value = BigInt(value);
      const mode = MODES[Number(await this.vault.mode())];
      if (mode === "PQ_ONLY" || mode === "HYBRID") this._needSeed();
      const callGas = await this.precheck(to, value, data);
      if (!(await confirm({ mode, to, value, data, callGas }))) throw new Error("已取消，未签名");
      let cur = null, next = null, nextHash = ZERO32;
      if (mode !== "ECDSA_ONLY") {
        cur = await this.currentPqIndex();
        if ((st.used || []).includes(cur)) throw new Error(`后量子密钥 #${cur} 已签过名，拒绝重复使用`);
        next = this.nextUnusedIndex(st, cur);
        nextHash = LamportKey.derive(this.seed, next).keyHash;
      }
      const d = await this.vault.digest(to, value, data, callGas, nextHash);
      const ecdsaSig = mode === "PQ_ONLY" ? "0x" : await this.signer.signMessage(E.getBytes(d));
      let revealed = ZEROS, other = ZEROS;
      if (cur !== null) {
        // 先把序号标记为已用再签名：即使页面在签名后崩溃，也不会再用这把密钥签别的消息
        st.used = [...(st.used || []), cur];
        this.saveState(st);
        ({ revealed, other } = LamportKey.derive(this.seed, cur).sign(d));
        // 只在本地校验，不把一次性签名发给 RPC 模拟
        if (!verify(d, revealed, other, await this.vault.pqKeyHash())) throw new Error("后量子签名本地校验失败");
      } else {
        await this.vault.execute.staticCall(to, value, data, callGas, ecdsaSig, revealed, other, nextHash);
      }
      const calldata = this.vault.interface.encodeFunctionData("execute",
        [to, value, data, callGas, ecdsaSig, revealed, other, nextHash]);
      st.pending = { calldata, vaultNonce: Number(await this.vault.nonce()), nextIndex: next ?? registerIndex, callGas };
      this.saveState(st);
      return this.resumePending();
    }

    _settle(st, p) {
      st.pending = null;
      if (p.nextIndex !== null && p.nextIndex !== undefined) st.registered = st.index = p.nextIndex;
      this.saveState(st);
    }

    /** 处理未确认交易：已上链则同步状态，否则重发同一份 calldata（不重新签名） */
    async resumePending() {
      const st = this.loadState() || {}, p = st.pending;
      if (!p) return null;
      if (Number(await this.vault.nonce()) > p.vaultNonce) { this._settle(st, p); return { synced: true }; }
      const req = { to: this.vault.target, data: p.calldata };
      const est = await this.provider.estimateGas({ ...req, from: this.account });
      const tx = await this.signer.sendTransaction({ ...req, gasLimit: (est * 12n) / 10n });
      st.pending.txHash = tx.hash;
      this.saveState(st);
      const rc = await tx.wait();
      this._settle(this.loadState(), p);
      const failed = rc.logs.map((l) => { try { return this.vault.interface.parseLog(l); } catch (_) { return null; } })
        .find((x) => x && x.name === "InnerCallFailed");
      return { hash: tx.hash, receipt: rc, innerFailed: !!failed, reason: failed ? failed.args.reason : null };
    }

    // ---------- 常用操作 ----------
    sendEth(to, wei, opt) { return this.execute(to, wei, "0x", opt); }
    sendToken(token, to, amount, opt) {
      const data = new E.Interface(ERC20).encodeFunctionData("transfer", [E.getAddress(to), amount]);
      return this.execute(token, 0n, data, opt);
    }
    async tokenInfo(token) {
      const c = new E.Contract(E.getAddress(token), ERC20, this.provider);
      const [decimals, symbol, bal] = await Promise.all([c.decimals(), c.symbol().catch(() => "?"), c.balanceOf(this.vault.target)]);
      return { decimals: Number(decimals), symbol, balance: bal };
    }
    _self(fn, args = []) { return this.vault.interface.encodeFunctionData(fn, args); }
    async enableHybrid(opt) {
      const st = this.loadState(), idx = this.nextUnusedIndex(st, -1);
      const h = LamportKey.derive(this._needSeed(), idx).keyHash;
      return this.execute(this.vault.target, 0n, this._self("enableHybrid", [h]), { ...opt, registerIndex: idx });
    }
    rollbackToEcdsa(opt) { return this.execute(this.vault.target, 0n, this._self("rollbackToEcdsa"), opt); }
    finalizePqOnly(opt) { return this.execute(this.vault.target, 0n, this._self("finalizePqOnly"), opt); }
    setEcdsaSigner(a, opt) { return this.execute(this.vault.target, 0n, this._self("setEcdsaSigner", [E.getAddress(a)]), opt); }
  }

  root.PQVault = { VaultClient, MODES, encryptSeed, decryptSeed, newSeed, LamportKey };
})(typeof window !== "undefined" ? window : globalThis);
