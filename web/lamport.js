/* Lamport 一次性签名（keccak256），与 pqshift/lamport.py 和 HybridVault.sol 逐位一致。
 * 依赖全局 ethers v6。私钥只在内存中派生，不离开浏览器。 */
(function (root) {
  "use strict";
  const { keccak256, getBytes, concat, hexlify, toBeHex } = root.ethers;

  function u64be(n) {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error("index 必须是非负整数");
    return getBytes(toBeHex(BigInt(n), 8));
  }

  class LamportKey {
    constructor(sk, pk) {
      this.sk = sk; // [[a, b] x256]，hex
      this.pk = pk; // 512 个 hex，pk[2i+b] = keccak(sk[i][b])
      this.used = false;
    }

    /** 由 32 字节种子和序号确定性派生第 index 把密钥 */
    static derive(seed, index) {
      const s = getBytes(seed);
      if (s.length !== 32) throw new Error("seed 必须是 32 字节");
      const prefix = concat([s, u64be(index)]);
      const sk = [], pk = [];
      for (let i = 0; i < 256; i++) {
        const a = keccak256(concat([prefix, new Uint8Array([i, 0])]));
        const b = keccak256(concat([prefix, new Uint8Array([i, 1])]));
        sk.push([a, b]);
        pk.push(keccak256(a), keccak256(b));
      }
      return new LamportKey(sk, pk);
    }

    get keyHash() {
      return keccak256(concat(this.pk));
    }

    /** 返回 {revealed, other}，各 256 个 bytes32 */
    sign(digest) {
      if (this.used) throw new Error("Lamport 密钥只能签名一次");
      const bits = BigInt(hexlify(getBytes(digest)));
      if (getBytes(digest).length !== 32) throw new Error("digest 必须是 32 字节");
      this.used = true;
      const revealed = [], other = [];
      for (let i = 0; i < 256; i++) {
        const bit = Number((bits >> BigInt(255 - i)) & 1n);
        revealed.push(this.sk[i][bit]);
        other.push(this.pk[2 * i + (1 - bit)]);
      }
      return { revealed, other };
    }
  }

  function verify(digest, revealed, other, keyHash) {
    const bits = BigInt(hexlify(getBytes(digest)));
    const pk = new Array(512);
    for (let i = 0; i < 256; i++) {
      const bit = Number((bits >> BigInt(255 - i)) & 1n);
      pk[2 * i + bit] = keccak256(revealed[i]);
      pk[2 * i + (1 - bit)] = other[i];
    }
    return keccak256(concat(pk)) === keyHash.toLowerCase();
  }

  root.PQLamport = { LamportKey, verify };
})(typeof window !== "undefined" ? window : globalThis);
