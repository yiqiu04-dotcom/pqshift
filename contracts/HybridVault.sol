// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title HybridVault v2 (PQShift)
/// @notice 金库从 ECDSA 逐步迁移到后量子签名。
///         模式 0 = 仅 ECDSA；1 = 混合（ECDSA + 后量子都要）；2 = 仅后量子。
///         后量子部分用 Lamport 一次性签名（基于哈希，抗量子），
///         每次签名同时承诺下一把公钥，实现自动轮换。
/// @dev 一次性密钥的签名一旦广播就公开了。所以在混合 / 仅后量子模式下，签名校验通过后
///      无论内部调用成败都必须推进 nonce 并轮换密钥，否则金库会锁死。
///      内部调用的 gas 预算 callGas 被签名绑定，调用方无法压低它来制造失败。
///      v2.1 新增 BEP-736 原生后量子算法（ML-DSA-65 位于 0x71、SLH-DSA-SHA2-128s 位于 0x72）：
///      链上只存公钥哈希，公钥随 calldata 提交；密钥可重复使用，轮换可选。
///      所在链没有预编译时无法切换到原生算法，金库继续用 Lamport。
///      v2.2：摘要改为 EIP-712 结构化数据，钱包能逐字段显示签名内容；切换到原生算法时必须
///      附带新密钥对 popDigest 的签名（持有证明），防止登记错公钥后金库永久锁死；
///      gas 检查计入 calldata 复制到内存的成本。
contract HybridVault {
    enum Mode { ECDSA_ONLY, HYBRID, PQ_ONLY }
    enum PqAlgorithm { LAMPORT, MLDSA65, SLHDSA128S }

    string public constant VERSION = "2.2.0";
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address to,uint256 value,bytes data,uint256 callGas,uint256 nonce,bytes32 nextPqKeyHash)");
    bytes32 private constant NAME_HASH = keccak256("PQShift HybridVault");
    bytes32 private constant VERSION_HASH = keccak256("2");
    bytes32 private constant POP_TAG = keccak256("PQShift.HybridVault.PoP");
    address private constant MLDSA65_VERIFY = address(0x71);
    address private constant SLHDSA128S_VERIFY = address(0x72);
    uint256 private constant MLDSA65_PK = 1952;
    uint256 private constant MLDSA65_SIG = 3309;
    uint256 private constant SLHDSA128S_PK = 32;
    uint256 private constant SLHDSA128S_SIG = 7856;
    /// @dev 外层执行 call 之后（发事件、返回）所需的余量
    uint256 private constant GAS_RESERVE = 40_000;
    uint256 private constant MAX_REASON = 256;

    address public ecdsaSigner;
    bytes32 public pqKeyHash;
    Mode public mode;
    uint256 public nonce;
    uint256 private _locked = 1;
    /// @dev 放在已有变量之后，不改变 v2.0 的存储布局
    PqAlgorithm public pqAlgorithm;

    event Executed(uint256 indexed nonce, address to, uint256 value, Mode mode);
    event EcdsaSignerChanged(address indexed oldSigner, address indexed newSigner);
    event ModeChanged(Mode from, Mode to);
    event PqAlgorithmChanged(PqAlgorithm from, PqAlgorithm to, bytes32 keyHash);
    event PqKeyRotated(bytes32 oldKey, bytes32 newKey);
    /// @notice 后量子模式下内部调用失败：nonce 与密钥照常推进，资金未转出
    event InnerCallFailed(uint256 indexed nonce, address to, uint256 value, bytes reason);

    error BadEcdsaSignature();
    error BadPqSignature();
    error OnlySelf();
    error InvalidTransition();
    error CallFailed(bytes reason);
    error OutOfGas();
    error Reentrancy();
    error WrongAlgorithm();
    error PrecompileUnavailable();

    /// @param _ecdsaSigner 当前钱包地址
    /// @param firstPqKeyHash 非 0 时直接以混合模式部署，省去一笔 enableHybrid
    constructor(address _ecdsaSigner, bytes32 firstPqKeyHash) payable {
        require(_ecdsaSigner != address(0), "signer=0");
        ecdsaSigner = _ecdsaSigner;
        if (firstPqKeyHash != bytes32(0)) {
            pqKeyHash = firstPqKeyHash;
            mode = Mode.HYBRID;
            emit ModeChanged(Mode.ECDSA_ONLY, Mode.HYBRID);
        }
    }

    receive() external payable {}

    // 允许通过 safeTransferFrom 接收 NFT
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external pure returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @notice EIP-712 交易摘要，绑定链 ID、合约地址、nonce、内部调用 gas 和下一把后量子公钥。
    ///         ECDSA（eth_signTypedData_v4）和后量子签名签的都是这同一个 32 字节值。
    function digest(address to, uint256 value, bytes calldata data, uint256 callGas, bytes32 nextPqKeyHash)
        public view returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(
            EXECUTE_TYPEHASH, to, value, keccak256(data), callGas, nonce, nextPqKeyHash));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice 登记原生后量子公钥前，新密钥要对这个值签名，证明用户确实持有私钥
    function popDigest(PqAlgorithm alg, bytes32 keyHash) public view returns (bytes32) {
        return keccak256(abi.encode(POP_TAG, block.chainid, address(this), alg, keyHash));
    }

    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 callGas,
        bytes calldata ecdsaSig,
        bytes32[256] calldata pqRevealed,
        bytes32[256] calldata pqOther,
        bytes32 nextPqKeyHash
    ) external nonReentrant {
        bytes32 d = digest(to, value, data, callGas, nextPqKeyHash);
        Mode m = mode;
        _checkEcdsa(m, d, ecdsaSig);
        if (m != Mode.ECDSA_ONLY) {
            if (pqAlgorithm != PqAlgorithm.LAMPORT) revert WrongAlgorithm();
            if (lamportKeyHash(d, pqRevealed, pqOther) != pqKeyHash) revert BadPqSignature();
            // 下一把公钥为 0 或与当前相同都会让金库无法再签名
            if (nextPqKeyHash == bytes32(0) || nextPqKeyHash == pqKeyHash) revert InvalidTransition();
            emit PqKeyRotated(pqKeyHash, nextPqKeyHash);
            pqKeyHash = nextPqKeyHash;
        }
        _run(m, to, value, data, callGas);
    }

    /// @notice 原生后量子算法（BEP-736）下执行。pqPublicKey 必须满足 keccak256(pqPublicKey) == pqKeyHash；
    ///         nextPqKeyHash 必须为 0（保留参数以保持 ABI 不变）。
    function executeNative(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 callGas,
        bytes calldata ecdsaSig,
        bytes calldata pqPublicKey,
        bytes calldata pqSignature,
        bytes32 nextPqKeyHash
    ) external nonReentrant {
        bytes32 d = digest(to, value, data, callGas, nextPqKeyHash);
        Mode m = mode;
        PqAlgorithm alg = pqAlgorithm;
        if (m == Mode.ECDSA_ONLY || alg == PqAlgorithm.LAMPORT) revert WrongAlgorithm();
        _checkEcdsa(m, d, ecdsaSig);
        if (keccak256(pqPublicKey) != pqKeyHash || !verifyNative(alg, pqPublicKey, d, pqSignature)) {
            revert BadPqSignature();
        }
        // 原生密钥可重复使用，不在这里轮换：换密钥走 setPqKey，必须附带新密钥的持有证明，
        // 否则承诺一个写错的哈希就会永久锁死金库
        if (nextPqKeyHash != bytes32(0)) revert InvalidTransition();
        _run(m, to, value, data, callGas);
    }

    /// @dev 仅 ECDSA / 混合模式需要 ECDSA 签名；仅后量子模式下 ECDSA 已作废
    function _checkEcdsa(Mode m, bytes32 d, bytes calldata ecdsaSig) internal view {
        if (m != Mode.PQ_ONLY && _recover(d, ecdsaSig) != ecdsaSigner) revert BadEcdsaSignature();
    }

    /// @dev 推进 nonce 并执行内部调用
    function _run(Mode m, address to, uint256 value, bytes calldata data, uint256 callGas) internal {
        uint256 n = nonce++;
        // 先把 calldata 复制进内存（大 calldata 的内存扩展很贵），再检查剩余 gas，
        // 保证被调用方确实能拿到签名里约定的 callGas（EIP-150 只转发 63/64）。
        // 不够就整笔回滚，签名仍有效，用户提高 gas 重发同一笔即可。
        bytes memory cd = data;
        if (gasleft() < callGas + callGas / 63 + GAS_RESERVE) revert OutOfGas();
        (bool ok, bytes memory reason) = _call(to, value, cd, callGas);
        if (!ok) {
            // 仅 ECDSA 模式没有一次性密钥，回滚无副作用
            if (m == Mode.ECDSA_ONLY) revert CallFailed(reason);
            // 后量子模式：签名已公开，必须完成密钥轮换，否则金库会因"只能重发必败交易"而锁死
            emit InnerCallFailed(n, to, value, reason);
            return;
        }
        emit Executed(n, to, value, m);
    }

    /// @notice 批量调用（经 execute 调用自身），一个签名完成多笔操作；任一失败则整批回滚
    function batch(address[] calldata tos, uint256[] calldata values, bytes[] calldata datas)
        external onlySelf
    {
        if (tos.length != values.length || tos.length != datas.length) revert InvalidTransition();
        for (uint256 i = 0; i < tos.length; i++) {
            (bool ok, bytes memory ret) = tos[i].call{value: values[i]}(datas[i]);
            if (!ok) revert CallFailed(ret);
        }
    }

    /// @notice 升级到混合模式：登记第一把后量子公钥（需经 execute 调用自身）
    function enableHybrid(bytes32 firstPqKeyHash) external onlySelf {
        if (mode != Mode.ECDSA_ONLY || firstPqKeyHash == bytes32(0)) revert InvalidTransition();
        _setPqKey(PqAlgorithm.LAMPORT, firstPqKeyHash);
        _setMode(Mode.HYBRID);
    }

    /// @notice 混合模式可回退到仅 ECDSA（回退本身也需要两种签名），保证迁移可逆
    function rollbackToEcdsa() external onlySelf {
        if (mode != Mode.HYBRID) revert InvalidTransition();
        _setPqKey(PqAlgorithm.LAMPORT, bytes32(0));
        _setMode(Mode.ECDSA_ONLY);
    }

    /// @notice 更换 ECDSA 签名人（例如旧钱包疑似泄露）。仅后量子模式下 ECDSA 已作废，不允许
    function setEcdsaSigner(address newSigner) external onlySelf {
        if (mode == Mode.PQ_ONLY || newSigner == address(0)) revert InvalidTransition();
        emit EcdsaSignerChanged(ecdsaSigner, newSigner);
        ecdsaSigner = newSigner;
    }

    /// @notice 最终切换到仅后量子，ECDSA 密钥作废，不可逆
    function finalizePqOnly() external onlySelf {
        if (mode != Mode.HYBRID) revert InvalidTransition();
        emit EcdsaSignerChanged(ecdsaSigner, address(0));
        ecdsaSigner = address(0);
        _setMode(Mode.PQ_ONLY);
    }

    /// @notice 从仅 ECDSA 直接升级到混合模式，并指定后量子算法（需经 execute 调用自身）。
    ///         原生算法必须附带公钥和持有证明 popSig；Lamport 两者留空。
    function enableHybridWith(PqAlgorithm alg, bytes32 firstPqKeyHash, bytes calldata pk, bytes calldata popSig)
        external onlySelf
    {
        if (mode != Mode.ECDSA_ONLY || firstPqKeyHash == bytes32(0)) revert InvalidTransition();
        _checkPop(alg, firstPqKeyHash, pk, popSig);
        _setPqKey(alg, firstPqKeyHash);
        _setMode(Mode.HYBRID);
    }

    /// @notice 在混合 / 仅后量子模式下切换后量子算法与公钥（例如 Lamport -> ML-DSA-65）
    /// @dev 外层 execute / executeNative 先完成密钥轮换再执行内部调用，所以这里写入的 keyHash 最终生效。
    ///      目标链没有对应预编译时回滚 PrecompileUnavailable，金库保持原算法。
    ///      原生算法必须附带公钥和持有证明，同时证明本链预编译真的能验签。
    function setPqKey(PqAlgorithm alg, bytes32 keyHash, bytes calldata pk, bytes calldata popSig)
        external onlySelf
    {
        if (mode == Mode.ECDSA_ONLY || keyHash == bytes32(0)) revert InvalidTransition();
        _checkPop(alg, keyHash, pk, popSig);
        _setPqKey(alg, keyHash);
    }

    /// @dev 原生算法：keccak256(pk) == keyHash 且 pk 对 popDigest 的签名有效
    function _checkPop(PqAlgorithm alg, bytes32 keyHash, bytes calldata pk, bytes calldata popSig) internal view {
        if (alg == PqAlgorithm.LAMPORT) return;
        if (!pqcAvailable(alg)) revert PrecompileUnavailable();
        if (keccak256(pk) != keyHash || !verifyNative(alg, pk, popDigest(alg, keyHash), popSig)) {
            revert BadPqSignature();
        }
    }

    /// @notice 由 Lamport 签名重建公钥并返回其哈希
    /// @dev 公钥布局 pk[2*i + b] = keccak256(sk[i][b])，i 为摘要第 i 位（从最高位起）
    function lamportKeyHash(bytes32 d, bytes32[256] calldata revealed, bytes32[256] calldata other)
        public pure returns (bytes32)
    {
        bytes32[512] memory pk;
        uint256 bits = uint256(d);
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (bits >> (255 - i)) & 1;
            pk[2 * i + bit] = keccak256(abi.encodePacked(revealed[i]));
            pk[2 * i + (1 - bit)] = other[i];
        }
        return keccak256(abi.encodePacked(pk));
    }

    /// @notice 用 BEP-736 预编译验证 ML-DSA-65 / SLH-DSA-SHA2-128s 签名（纯签名，空 context）
    /// @dev 输入 = publicKey || message(32B) || signature；返回 32 字节 uint256，1 为有效。
    ///      长度不对直接判无效；预编译不存在时返回数据为空，同样判无效。
    function verifyNative(PqAlgorithm alg, bytes calldata pk, bytes32 m, bytes calldata sig)
        public view returns (bool)
    {
        address pre;
        if (alg == PqAlgorithm.MLDSA65) {
            if (pk.length != MLDSA65_PK || sig.length != MLDSA65_SIG) return false;
            pre = MLDSA65_VERIFY;
        } else if (alg == PqAlgorithm.SLHDSA128S) {
            if (pk.length != SLHDSA128S_PK || sig.length != SLHDSA128S_SIG) return false;
            pre = SLHDSA128S_VERIFY;
        } else {
            return false;
        }
        (bool ok, bytes memory ret) = pre.staticcall(abi.encodePacked(pk, m, sig));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @notice 当前链是否提供该算法：Lamport 永远可用；原生算法用空输入探测预编译，
    ///         BEP-736 规定畸形输入返回 32 字节 0，而没有预编译的地址返回空数据
    function pqcAvailable(PqAlgorithm alg) public view returns (bool) {
        if (alg == PqAlgorithm.LAMPORT) return true;
        address pre = alg == PqAlgorithm.MLDSA65 ? MLDSA65_VERIFY : SLHDSA128S_VERIFY;
        (bool ok, bytes memory ret) = pre.staticcall("");
        return ok && ret.length == 32;
    }

    function _setPqKey(PqAlgorithm alg, bytes32 keyHash) internal {
        if (!pqcAvailable(alg)) revert PrecompileUnavailable();
        emit PqAlgorithmChanged(pqAlgorithm, alg, keyHash);
        pqAlgorithm = alg;
        pqKeyHash = keyHash;
    }

    /// @dev 低级调用，返回数据最多复制 MAX_REASON 字节，防止恶意合约用超大返回值耗尽 gas
    function _call(address to, uint256 value, bytes memory cd, uint256 gasLimit)
        internal returns (bool ok, bytes memory reason)
    {
        assembly {
            ok := call(gasLimit, to, value, add(cd, 0x20), mload(cd), 0, 0)
            let len := returndatasize()
            if gt(len, MAX_REASON) { len := MAX_REASON }
            reason := mload(0x40)
            mstore(reason, len)
            returndatacopy(add(reason, 0x20), 0, len)
            mstore(0x40, add(add(reason, 0x20), and(add(len, 31), not(31))))
        }
    }

    function _setMode(Mode m) internal {
        emit ModeChanged(mode, m);
        mode = m;
    }

    function _recover(bytes32 d, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        // 拒绝高 s 值，防止签名延展性
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        if (v != 27 && v != 28) return address(0);
        // d 已是 EIP-712 的 "\x19\x01" 哈希，直接恢复
        return ecrecover(d, v, r, s);
    }
}
