"""Lamport 一次性签名（基于 keccak256，与 HybridVault.sol 的验证逻辑一致）。

安全性只依赖哈希函数，量子计算机用 Grover 算法也只能把 256 位降到约 128 位安全。
每把密钥只能签一次，所以合约每次执行都会轮换到下一把。
"""
import os
from dataclasses import dataclass
from typing import List, Tuple

from eth_utils import keccak


@dataclass
class LamportKey:
    sk: List[Tuple[bytes, bytes]]  # 256 对私钥
    pk: List[bytes]                # 512 个公钥，pk[2*i + b] = keccak(sk[i][b])
    used: bool = False

    @classmethod
    def generate(cls) -> "LamportKey":
        sk = [(os.urandom(32), os.urandom(32)) for _ in range(256)]
        pk = []
        for a, b in sk:
            pk += [keccak(a), keccak(b)]
        return cls(sk, pk)

    @classmethod
    def derive(cls, seed: bytes, index: int) -> "LamportKey":
        """由 32 字节种子和序号确定性派生第 index 把密钥，只需备份种子"""
        if len(seed) != 32:
            raise ValueError("seed 必须是 32 字节")
        prefix = seed + index.to_bytes(8, "big")
        sk = [(keccak(prefix + bytes([i, 0])), keccak(prefix + bytes([i, 1]))) for i in range(256)]
        pk = []
        for a, b in sk:
            pk += [keccak(a), keccak(b)]
        return cls(sk, pk)

    @property
    def key_hash(self) -> bytes:
        return keccak(b"".join(self.pk))

    def sign(self, digest: bytes) -> Tuple[List[bytes], List[bytes]]:
        if self.used:
            raise RuntimeError("Lamport 密钥只能签名一次")
        self.used = True
        bits = int.from_bytes(digest, "big")
        revealed, other = [], []
        for i in range(256):
            bit = (bits >> (255 - i)) & 1
            revealed.append(self.sk[i][bit])
            other.append(self.pk[2 * i + (1 - bit)])
        return revealed, other


def verify(digest: bytes, revealed: List[bytes], other: List[bytes], key_hash: bytes) -> bool:
    bits = int.from_bytes(digest, "big")
    pk = [b""] * 512
    for i in range(256):
        bit = (bits >> (255 - i)) & 1
        pk[2 * i + bit] = keccak(revealed[i])
        pk[2 * i + (1 - bit)] = other[i]
    return keccak(b"".join(pk)) == key_hash
