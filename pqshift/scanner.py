"""公钥暴露扫描器：判断 EVM 链上地址的密钥是否已暴露给量子攻击。

判断规则：
- EOA 发过交易（nonce > 0）：链上签名可还原出公钥，Shor 算法可据此求私钥 → 已暴露
- EOA 从未发过交易：链上只有地址（公钥哈希），暂未暴露
- EIP-7702 委托账户（code 以 0xef0100 开头）：底层仍是 EOA 私钥 → 按 EOA 判断
- Safe 多签：逐个扫描 owner，统计暴露的 owner 数是否达到门限
"""
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

from .pubkey import RecoveryError, recover_for_address

CHAINS = {
    "bsc": {"name": "BNB Chain", "rpc": "https://bsc-dataseed.bnbchain.org", "symbol": "BNB"},
    "eth": {"name": "Ethereum", "rpc": "https://ethereum-rpc.publicnode.com", "symbol": "ETH"},
    "base": {"name": "Base", "rpc": "https://mainnet.base.org", "symbol": "ETH"},
    "arb": {"name": "Arbitrum One", "rpc": "https://arb1.arbitrum.io/rpc", "symbol": "ETH"},
}

SAFE_ABI = [
    {"name": "getOwners", "type": "function", "stateMutability": "view", "inputs": [],
     "outputs": [{"type": "address[]"}]},
    {"name": "getThreshold", "type": "function", "stateMutability": "view", "inputs": [],
     "outputs": [{"type": "uint256"}]},
    {"name": "VERSION", "type": "function", "stateMutability": "view", "inputs": [],
     "outputs": [{"type": "string"}]},
]


@dataclass
class Finding:
    address: str
    kind: str              # eoa / eip7702 / safe / contract
    exposed: bool
    risk: str              # critical / high / medium / low / info
    reason: str
    nonce: int = 0
    balance: float = 0.0
    owners: List["Finding"] = field(default_factory=list)
    threshold: Optional[int] = None
    exposed_owners: Optional[int] = None
    safe_version: Optional[str] = None
    pubkey: Optional[dict] = None          # 从链上签名还原出的公钥（证明已暴露）
    pubkey_error: Optional[str] = None

    def to_dict(self):
        return asdict(self)


class Scanner:
    def __init__(self, chain: str = "bsc", w3: Optional[Web3] = None):
        if chain not in CHAINS and w3 is None:
            raise ValueError(f"不支持的链：{chain}")
        self.chain = CHAINS.get(chain, {"name": "local", "symbol": "ETH"})
        if w3 is None:
            w3 = Web3(Web3.HTTPProvider(self.chain["rpc"], request_kwargs={"timeout": 15}))
            w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)  # BSC 区块头 extraData 超长
        self.w3 = w3

    def scan(self, address: str, _depth: int = 0, tx_hash: Optional[str] = None,
             recover: bool = True, max_blocks: int = 0) -> Finding:
        """recover=True 时对已暴露的 EOA 实际还原公钥；tx_hash 可指定一笔该地址发出的交易"""
        if not Web3.is_address(address):
            raise ValueError(f"地址格式错误：{address}")
        addr = Web3.to_checksum_address(address)
        f = self._scan(addr, _depth)
        if recover and f.exposed and f.kind in ("eoa", "eip7702"):
            self.attach_pubkey(f, tx_hash, max_blocks)
        for o in f.owners:
            if recover and o.exposed:
                self.attach_pubkey(o, None, max_blocks)
        return f

    def attach_pubkey(self, f: Finding, tx_hash=None, max_blocks=0):
        try:
            f.pubkey = recover_for_address(self.w3, f.address, tx_hash, max_blocks)
        except (RecoveryError, ValueError) as e:
            f.pubkey_error = str(e)
        except Exception as e:  # 网络错误等不影响扫描结果本身
            f.pubkey_error = f"{type(e).__name__}: {e}"

    def _scan(self, addr: str, _depth: int) -> Finding:
        code = bytes(self.w3.eth.get_code(addr))
        nonce = self.w3.eth.get_transaction_count(addr)
        balance = float(Web3.from_wei(self.w3.eth.get_balance(addr), "ether"))

        if not code or code[:3] == b"\xef\x01\x00":
            kind = "eip7702" if code else "eoa"
            return self._eoa_finding(addr, kind, nonce, balance)
        if _depth < 2:
            safe = self._try_safe(addr, balance, _depth)
            if safe:
                return safe
        return Finding(addr, "contract", False, "info",
                       "普通合约，没有私钥；需要人工检查其管理员（owner/admin）权限", nonce, balance)

    def _eoa_finding(self, addr, kind, nonce, balance) -> Finding:
        if nonce > 0:
            risk = "critical" if balance > 0 else "high"
            reason = f"已发出 {nonce} 笔交易，公钥可从签名中还原，量子计算机可据此推出私钥"
            return Finding(addr, kind, True, risk, reason, nonce, balance)
        return Finding(addr, kind, False, "low",
                       "从未发过交易，链上只有公钥哈希；首次签名后即暴露", nonce, balance)

    def _try_safe(self, addr, balance, depth) -> Optional[Finding]:
        c = self.w3.eth.contract(address=addr, abi=SAFE_ABI)
        try:
            owners = c.functions.getOwners().call()
            threshold = c.functions.getThreshold().call()
        except Exception:
            return None
        try:
            version = c.functions.VERSION().call()
        except Exception:
            version = None
        owner_findings = [self._scan(Web3.to_checksum_address(o), depth + 1) for o in owners]
        n_exposed = sum(1 for o in owner_findings if o.exposed)
        if n_exposed >= threshold:
            risk, exposed = ("critical" if balance > 0 else "high"), True
            reason = f"{n_exposed}/{len(owners)} 个签名人公钥已暴露，达到 {threshold} 签门限，量子攻击者可直接动用金库"
        elif n_exposed > 0:
            risk, exposed = "medium", False
            reason = f"{n_exposed}/{len(owners)} 个签名人公钥已暴露，未达 {threshold} 签门限"
        else:
            risk, exposed = "low", False
            reason = "所有签名人公钥均未暴露"
        return Finding(addr, "safe", exposed, risk, reason, 0, balance, owner_findings,
                       threshold, n_exposed, version)


def summarize(findings: List[Finding]) -> dict:
    order = ["critical", "high", "medium", "low", "info"]
    counts = {r: 0 for r in order}
    for f in findings:
        counts[f.risk] += 1
    return {"total": len(findings), "by_risk": counts,
            "exposed": sum(1 for f in findings if f.exposed)}
