"""BEP-736 原生后量子签名：ML-DSA-65（FIPS 204，0x71）与 SLH-DSA-SHA2-128s（FIPS 205，0x72）。

提供确定性密钥派生、签名，以及给本地 py-evm 链挂上两个预编译的模拟实现
（主网 BSC 激活 BEP-736 之前，本地测试和 devnet 用它模拟）。
两种算法都是"纯签名"模式，context 为空。
"""
import hashlib
import hmac
from dataclasses import dataclass

from dilithium_py.ml_dsa import ML_DSA_65
from slhdsa.lowlevel import slhdsa as _slh
from slhdsa.lowlevel.addresses import Address as _SlhAddress
from slhdsa.lowlevel.parameters import sha2_128s as _SLH_PAR
from slhdsa.lowlevel.xmss import XMSS as _XMSS
from web3 import Web3

LAMPORT, MLDSA65, SLHDSA128S = 0, 1, 2
ALG_NAMES = {LAMPORT: "Lamport", MLDSA65: "ML-DSA-65", SLHDSA128S: "SLH-DSA-SHA2-128s"}

MLDSA65_ADDR = b"\x00" * 19 + b"\x71"
SLHDSA128S_ADDR = b"\x00" * 19 + b"\x72"
MLDSA65_GAS = 9_000
SLHDSA128S_GAS = 30_000
MLDSA65_PK, MLDSA65_SIG = 1952, 3309
SLHDSA128S_PK, SLHDSA128S_SIG = 32, 7856
_ONE = (1).to_bytes(32, "big")
_ZERO = b"\x00" * 32


def _kdf(seed: bytes, label: str, index: int) -> bytes:
    return hmac.new(seed, f"PQShift.{label}.{index}".encode(), hashlib.sha256).digest()


@dataclass(frozen=True)
class NativeKey:
    """一把可重复使用的原生后量子密钥"""
    alg: int
    public_key: bytes
    _secret: object

    @property
    def key_hash(self) -> bytes:
        """金库里登记的是 keccak256(公钥)"""
        return bytes(Web3.keccak(self.public_key))

    @classmethod
    def derive(cls, seed: bytes, alg: int, index: int = 0) -> "NativeKey":
        if alg == MLDSA65:
            pk, sk = ML_DSA_65.key_derive(_kdf(seed, "mldsa65", index))
            return cls(alg, pk, sk)
        if alg == SLHDSA128S:
            n = _SLH_PAR.n
            m = _kdf(seed, "slhdsa128s", index) + _kdf(seed, "slhdsa128s.b", index)
            sk_seed, sk_prf, pk_seed = m[:n], m[n:2 * n], m[2 * n:3 * n]
            root = _XMSS(_SLH_PAR).node(sk_seed, 0, _SLH_PAR.h_m, pk_seed, _SlhAddress(_SLH_PAR.d - 1, 0))
            return cls(alg, pk_seed + root, (sk_seed, sk_prf, pk_seed, root))
        raise ValueError(f"unsupported algorithm {alg}")

    def sign(self, msg32: bytes) -> bytes:
        """对 32 字节摘要做确定性纯签名（空 context）"""
        if len(msg32) != 32:
            raise ValueError("message must be 32 bytes")
        if self.alg == MLDSA65:
            return ML_DSA_65.sign(self._secret, msg32, ctx=b"", deterministic=True)
        return _slh.sign(b"\x00\x00" + msg32, self._secret, _SLH_PAR)


def verify(alg: int, pk: bytes, msg32: bytes, sig: bytes) -> bool:
    """与链上预编译相同的判定规则，任何畸形输入都返回 False"""
    try:
        if alg == MLDSA65:
            if len(pk) != MLDSA65_PK or len(sig) != MLDSA65_SIG or len(msg32) != 32:
                return False
            return bool(ML_DSA_65.verify(pk, msg32, sig, ctx=b""))
        if alg == SLHDSA128S:
            if len(pk) != SLHDSA128S_PK or len(sig) != SLHDSA128S_SIG or len(msg32) != 32:
                return False
            return bool(_slh.verify(b"\x00\x00" + msg32, sig, (pk[:16], pk[16:]), _SLH_PAR))
    except Exception:
        return False
    return False


def _precompile(alg: int, gas: int, pk_len: int, sig_len: int):
    def run(computation):
        computation.consume_gas(gas, reason=f"BEP-736 {ALG_NAMES[alg]}")
        data = computation.msg.data_as_bytes
        ok = len(data) == pk_len + 32 + sig_len and verify(
            alg, data[:pk_len], data[pk_len:pk_len + 32], data[pk_len + 32:])
        computation.output = _ONE if ok else _ZERO
        return computation
    return run


PRECOMPILES = {
    MLDSA65_ADDR: _precompile(MLDSA65, MLDSA65_GAS, MLDSA65_PK, MLDSA65_SIG),
    SLHDSA128S_ADDR: _precompile(SLHDSA128S, SLHDSA128S_GAS, SLHDSA128S_PK, SLHDSA128S_SIG),
}


def _computation_classes():
    from eth.vm.forks.prague.computation import PragueComputation
    return [PragueComputation]


def install_precompiles() -> None:
    """给本进程内所有 Prague 链挂上 0x71 / 0x72（模拟 BSC 激活 BEP-736 之后）"""
    for c in _computation_classes():
        c._precompiles = {**c._precompiles, **PRECOMPILES}


def uninstall_precompiles() -> None:
    """移除预编译，模拟尚未支持 BEP-736 的链"""
    for c in _computation_classes():
        c._precompiles = {k: v for k, v in c._precompiles.items() if k not in PRECOMPILES}


def precompiles_installed() -> bool:
    return all(a in c._precompiles for c in _computation_classes() for a in PRECOMPILES)
