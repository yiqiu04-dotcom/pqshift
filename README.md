# PQShift Demo

1. **公钥暴露扫描**：读取 BNB Chain / Ethereum / Base / Arbitrum 主网数据，判断 EOA、EIP-7702 账户和 Safe 多签的公钥是否已暴露。
2. **金库迁移演示**：在本地 EVM 上部署 `contracts/HybridVault.sol`，走完 仅 ECDSA → 混合双签 → 回退 → 仅后量子 的流程。

## 运行

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -W ignore server.py   # 打开 http://127.0.0.1:8787
```

首次运行迁移演示会自动下载 solc 0.8.24。

### 金库管理界面（web/app.html）

```bash
.venv/bin/python -W ignore -m pqshift.devnet 8545          # 本地链，chainId 见输出
cd web && python3 -m http.server 8000                       # 打开 http://127.0.0.1:8000/app.html
```

在 MetaMask 里添加网络 `http://127.0.0.1:8545`，导入 devnet 打印的测试私钥。种子只在浏览器里用 PBKDF2(60 万次)+AES-GCM 加密保存。

### 币安智能链（BSC）

页面右上角选「BSC 测试网」（链 97）或「BSC 主网」（链 56），点「连接钱包」会让 MetaMask 自动添加并切换网络。
测试币领取：https://www.bnbchain.org/en/testnet-faucet 。实测（2026-12）部署约 115 万 gas，主网约 0.00006 BNB；混合模式单笔约 68 万 gas，约 0.00003 BNB。
主网首次连接会弹出未审计风险确认。

### 测试

```bash
.venv/bin/python -m pytest tests -q    # 合约、BEP-736 原生后量子、devnet、SDK、界面 E2E，共 72 项；界面测试需要本机装 Chrome
```

## 已知限制

- 链上有 BEP-736 预编译时，金库直接用 ML-DSA-65（`0x71`）或 SLH-DSA-SHA2-128s（`0x72`）验签，混合模式单笔约 23.8 万 gas；没有预编译的链回退到 Lamport 一次性签名（只依赖 keccak256），单笔约 68 万 gas，主要来自 16KB 的签名 calldata。
- BEP-736 目前是 Draft，测试里的预编译是本地模拟实现，等 BSC 测试网上线后再做实链验证。
- 合约未经审计，只能在本地链上使用。
