"""后量子密钥生成演示：随机种子 → 派生密钥 → 对消息签名 → 本地验签。

供网页「密钥生成器」调用。种子每次随机生成，只用于演示，不要拿来保管资产。
"""
import os
import time

from eth_utils import keccak

from pqshift import bep736
from pqshift.lamport import LamportKey, verify as lamport_verify

ALGS = {"mldsa65": bep736.MLDSA65, "slhdsa128s": bep736.SLHDSA128S, "lamport": bep736.LAMPORT}
INFO = {
    "mldsa65": {"name": "ML-DSA-65", "standard": "NIST FIPS 204", "family": "格密码 (Module-LWE)",
                "precompile": "0x71", "level": "NIST 3 级"},
    "slhdsa128s": {"name": "SLH-DSA-SHA2-128s", "standard": "NIST FIPS 205", "family": "无状态哈希签名",
                   "precompile": "0x72", "level": "NIST 1 级"},
    "lamport": {"name": "Lamport OTS", "standard": "keccak256 一次性签名", "family": "哈希签名（一次性）",
                "precompile": "无（合约内验证）", "level": "约 128 位（Grover）"},
}


def keygen(alg: str, message: str) -> dict:
    if alg not in ALGS:
        raise ValueError(f"不支持的算法：{alg}")
    seed = os.urandom(32)
    digest = keccak(message.encode())
    t0 = time.perf_counter()
    if alg == "lamport":
        key = LamportKey.derive(seed, 0)
        t1 = time.perf_counter()
        revealed, other = key.sign(digest)
        t2 = time.perf_counter()
        ok = lamport_verify(digest, revealed, other, key.key_hash)
        pk, sig, key_hash = b"".join(key.pk), b"".join(revealed + other), key.key_hash
    else:
        key = bep736.NativeKey.derive(seed, ALGS[alg], 0)
        t1 = time.perf_counter()
        sig = key.sign(digest)
        t2 = time.perf_counter()
        ok = bep736.verify(ALGS[alg], key.public_key, digest, sig)
        pk, key_hash = key.public_key, key.key_hash
    # 篡改一位后必须验签失败，证明不是摆设
    bad = bytes([digest[0] ^ 1]) + digest[1:]
    if alg == "lamport":
        tampered = lamport_verify(bad, revealed, other, key_hash)
    else:
        tampered = bep736.verify(ALGS[alg], pk, bad, sig)
    return {**INFO[alg], "alg": alg, "seed": "0x" + seed.hex(), "message": message,
            "digest": "0x" + digest.hex(), "public_key": "0x" + pk.hex(), "pk_bytes": len(pk),
            "key_hash": "0x" + key_hash.hex(), "signature_preview": "0x" + sig[:96].hex(),
            "sig_bytes": len(sig), "verified": ok, "tampered_rejected": not tampered,
            "keygen_ms": round((t1 - t0) * 1000, 1), "sign_ms": round((t2 - t1) * 1000, 1)}
