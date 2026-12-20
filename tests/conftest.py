"""共享测试夹具：编译金库和各种恶意/辅助合约，提供签名、执行和错误解码的工具。"""
import sys
from pathlib import Path

import pytest
import solcx
from eth_account import Account
from web3 import EthereumTesterProvider, Web3
from web3.logs import DISCARD

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pqshift import bep736  # noqa: E402
from pqshift.bep736 import NativeKey  # noqa: E402
from pqshift.lamport import LamportKey  # noqa: E402
from pqshift.migration import SOLC_VERSION, compile_vault  # noqa: E402

ZERO32 = b"\x00" * 32
EMPTY_PQ = [ZERO32] * 256
# CallFailed 放最前：它会把内部错误包在 reason 里，外层错误优先
VAULT_ERRORS = ["CallFailed(bytes)", "BadEcdsaSignature", "BadPqSignature", "OnlySelf",
                "InvalidTransition", "OutOfGas", "Reentrancy", "WrongAlgorithm",
                "PrecompileUnavailable"]

MOCKS = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Reverter { function boom() external payable { revert("nope"); } }
contract GasBurner { fallback() external payable { while (true) {} } }
contract ReturnBomb {
    uint256 public size;
    constructor(uint256 s) { size = s; }
    fallback() external payable { uint256 s = size; assembly { return(0, s) } }
}
contract RevertBomb {
    fallback() external payable { assembly { revert(0, 1000000) } }
}
contract Reenter {
    address public target; bytes public payload; bool public succeeded;
    function arm(address t, bytes calldata p) external { target = t; payload = p; }
    fallback() external payable {
        (bool ok, bytes memory r) = target.call(payload);
        if (!ok) assembly { revert(add(r, 32), mload(r)) }
        succeeded = true;
    }
}
contract Token {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 a) external { balanceOf[to] += a; }
    function transfer(address to, uint256 a) external returns (bool) {
        require(balanceOf[msg.sender] >= a, "balance");
        balanceOf[msg.sender] -= a; balanceOf[to] += a; return true;
    }
}
interface IERC721Receiver {
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4);
}
contract Nft {
    mapping(uint256 => address) public ownerOf;
    function mint(address to, uint256 id) external { ownerOf[id] = to; }
    function safeMint(address to, uint256 id) external {
        ownerOf[id] = to;
        require(IERC721Receiver(to).onERC721Received(msg.sender, address(0), id, "")
            == IERC721Receiver.onERC721Received.selector, "not receiver");
    }
    function transferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from && msg.sender == from, "auth");
        ownerOf[id] = to;
    }
}
"""


@pytest.fixture(scope="session")
def artifacts():
    abi, bytecode = compile_vault()
    out = solcx.compile_source(MOCKS, output_values=["abi", "bin"], solc_version=SOLC_VERSION,
                               evm_version="paris")
    mocks = {k.split(":")[-1]: (v["abi"], v["bin"]) for k, v in out.items()}
    return {"HybridVault": (abi, bytecode), **mocks}


def error_name(exc: Exception) -> str:
    """把回滚异常解码成合约自定义错误名"""
    msg = str(exc) + " " + repr(getattr(exc, "data", ""))
    for err in VAULT_ERRORS:
        sel = bytes(Web3.keccak(text=err if "(" in err else err + "()")[:4])
        # eth-tester 以 bytes repr 形式给出错误数据；RPC 节点给十六进制
        if repr(sel)[2:-1] in msg or sel.hex() in msg or err.split("(")[0] in msg:
            return err.split("(")[0]
    return msg[:200]


class VaultError(Exception):
    pass


class Env:
    """一条全新的本地链 + 一个金库 + 管理员 ECDSA 密钥 + 确定性派生的后量子密钥序列"""

    def __init__(self, artifacts, hybrid=False):
        self.art = artifacts
        self.w3 = Web3(EthereumTesterProvider())
        self.sender = self.w3.eth.accounts[0]
        self.admin = Account.create()
        self.seed = Account.create().key
        self.pq_index = 0
        first = self.pq().key_hash if hybrid else ZERO32
        self.vault = self.deploy("HybridVault", self.admin.address, first,
                                 value=Web3.to_wei(10, "ether"))

    def pq(self, index=None) -> LamportKey:
        return LamportKey.derive(self.seed, self.pq_index if index is None else index)

    def deploy(self, name, *args, value=0):
        abi, bytecode = self.art[name]
        tx = self.w3.eth.contract(abi=abi, bytecode=bytecode).constructor(*args).transact(
            {"from": self.sender, "value": value})
        addr = self.w3.eth.wait_for_transaction_receipt(tx).contractAddress
        return self.w3.eth.contract(address=addr, abi=abi)

    @property
    def mode(self):
        return self.vault.functions.mode().call()

    def balance(self, addr):
        return self.w3.eth.get_balance(addr)

    def self_call(self, fn, *args):
        return self.vault.encode_abi(fn, args=list(args))

    def sign(self, to, value=0, data=b"", call_gas=200_000, ecdsa_key="admin", pq=None,
             next_hash=None):
        """构造 execute 的参数。pq=None 时按当前模式自动决定是否附带后量子签名"""
        mode = self.mode
        use_pq = (mode != 0) if pq is None else pq
        if next_hash is None:
            next_hash = self.pq(self.pq_index + 1).key_hash if use_pq else ZERO32
        d = self.vault.functions.digest(to, value, data, call_gas, next_hash).call()
        key = self.admin if ecdsa_key == "admin" else ecdsa_key
        sig = key.unsafe_sign_hash(d).signature if key else b""
        revealed, other = self.pq().sign(d) if use_pq else (EMPTY_PQ, EMPTY_PQ)
        return [to, value, data, call_gas, sig, revealed, other, next_hash]

    def execute(self, args, gas=3_000_000, rotate=True):
        """先 eth_call 模拟（失败抛出带错误名的异常），再真实发送；成功后推进本地密钥序号"""
        fn = self.vault.functions.execute(*args)
        try:
            fn.call({"from": self.sender, "gas": gas})
        except Exception as e:
            raise VaultError(error_name(e)) from e
        rc = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": self.sender, "gas": gas}))
        assert rc.status == 1
        if rotate and args[7] != ZERO32:
            self.pq_index += 1
        return rc

    def native(self, alg, index=0) -> NativeKey:
        return NativeKey.derive(self.seed, alg, index)

    def pop_args(self, alg, key=None):
        """setPqKey / enableHybridWith 的参数：(alg, keyHash, pk, popSig)。Lamport 时 key 为 LamportKey"""
        if alg == bep736.LAMPORT:
            return [alg, key.key_hash, b"", b""]
        pop = self.vault.functions.popDigest(alg, key.key_hash).call()
        return [alg, key.key_hash, key.public_key, key.sign(pop)]

    def sign_native(self, key: NativeKey, to, value=0, data=b"", call_gas=200_000, ecdsa_key="admin",
                    next_hash=ZERO32, pk=None):
        """构造 executeNative 的参数；默认不轮换密钥"""
        d = self.vault.functions.digest(to, value, data, call_gas, next_hash).call()
        k = self.admin if ecdsa_key == "admin" else ecdsa_key
        sig = k.unsafe_sign_hash(d).signature if k else b""
        return [to, value, data, call_gas, sig, key.public_key if pk is None else pk, key.sign(d), next_hash]

    def execute_native(self, args, gas=3_000_000):
        fn = self.vault.functions.executeNative(*args)
        try:
            fn.call({"from": self.sender, "gas": gas})
        except Exception as e:
            raise VaultError(error_name(e)) from e
        rc = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": self.sender, "gas": gas}))
        assert rc.status == 1
        return rc

    def events(self, rc, name):
        return getattr(self.vault.events, name)().process_receipt(rc, errors=DISCARD)


@pytest.fixture
def env(artifacts):
    return Env(artifacts)


@pytest.fixture
def hybrid(artifacts):
    return Env(artifacts, hybrid=True)


@pytest.fixture
def pqc_chain():
    """模拟已激活 BEP-736 的链（0x71 / 0x72 可用）"""
    bep736.install_precompiles()
    yield
    bep736.uninstall_precompiles()


@pytest.fixture
def legacy_chain():
    """模拟未激活 BEP-736 的链（例如今天的 BSC 主网、以太坊）"""
    was = bep736.precompiles_installed()
    bep736.uninstall_precompiles()
    yield
    if was:
        bep736.install_precompiles()
