# PQShift Demo

官网（`web/index.html`）包含：协议介绍、地址量子风险扫描、密钥实验室（链上公钥还原 / 浏览器本地生成 ECDSA 密钥 / ML-DSA-65、SLH-DSA、Lamport 后量子密钥生成与验签）、金库迁移沙盒。

1. **公钥暴露扫描**：读取 BNB Chain / Ethereum / Base / Arbitrum 主网数据，判断 EOA、EIP-7702 账户和 Safe 多签的公钥是否已暴露。
2. **金库迁移演示**：在本地 EVM 上部署 `contracts/HybridVault.sol`，走完 仅 ECDSA → 混合双签 → 回退 → 仅后量子 的流程。

## BSC Hooke 硬分叉（BEP-736）

BNB Chain 的 Hooke 硬分叉上线 BEP-736 后量子验签预编译（[公告](https://docs.bnbchain.org/announce/hooke-bsc/)、[集成指南](https://docs.bnbchain.org/post-quantum/phase-0/integration/)）：

| 网络 | 激活时间 |
|---|---|
| BSC 测试网 Chapel（链 97） | 2026-12-21 06:30 UTC（北京时间 14:30），客户端 BSC-Geth v1.8.3 / BSC-Reth v1.0.1 |
| BSC 主网 | 计划 2027 年 1 月中下旬，具体时间另行公布 |

| 算法 | 地址 | 验签 gas | 标准 |
|---|---|---|---|
| ML-DSA-65 | `0x71` | 9,000 | FIPS 204 |
| SLH-DSA-SHA2-128s | `0x72` | 30,000 | FIPS 205 |

Hooke 只提供验签能力：现有 EOA 继续用 ECDSA，余额不会自动受保护。`HybridVault` 按官方集成规范调用这两个预编译（输入 `pk || msg32 || sig`、精确长度校验、返回值必须为 1、金库存 `keccak256(pk)`、摘要绑定 chainid/金库地址/nonce），用 `pqcAvailable()` 探测是否已激活；未激活时回退到 Lamport，同一个合约在硬分叉前后都能用。`PQ_ONLY` 阶段关闭 ECDSA 路径，堵住官方文档提醒的"ECDSA 密钥仍能替换所有者"的风险。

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
.venv/bin/python -m pytest tests -q    # 合约、BEP-736 原生后量子、devnet、SDK、界面 E2E，共 81 项；界面测试需要本机装 Chrome
```

## 已知限制

- 链上有 BEP-736 预编译时，金库直接用 ML-DSA-65（`0x71`）或 SLH-DSA-SHA2-128s（`0x72`）验签，混合模式单笔约 23.8 万 gas；没有预编译的链回退到 Lamport 一次性签名（只依赖 keccak256），单笔约 68 万 gas，主要来自 16KB 的签名 calldata。
- 测试里的 BEP-736 预编译是本地模拟实现（`pqshift/bep736.py`，gas 与长度和官方一致）。Chapel 测试网 2026-12-21 激活 Hooke 后再做实链验证。
- 合约未经审计，只能在本地链上使用。
