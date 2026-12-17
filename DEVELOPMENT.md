# 总开发文档

- 项目：`wallet`（主 App + 签名端）
- 版本：0.1
- 日期：2026-12-17
- 状态：Phase 0 · Increment 1/2 已合并；Android 签名端 A1 原型 APK 已实现，等待人工核验
- 总索引：[README.md](README.md)

---

## 1. 项目目标

构建一套双端加密钱包：

- **主 App（Phone A，在线）**：展示资产、构造交易、连接 dApp、广播交易；
- **签名端（Phone B，离线）**：保存 seed 密文信封与硬件因子，独立解析交易、认证、签名；
- 两端通过统一的 `sign-request` / `sign-response` 协议通信；
- 传输通道支持二维码、BLE，以及同机双 App 的 Local Transport；
- 支持主流 EVM 链与标准 ERC-20，按阶段扩展非 EVM 链。

**非目标（v1 不做）**：

- 主 App 保存 seed / 私钥；
- 主 App 本地签名或自动签名；
- 签名端联网、连接 dApp、保存 dApp 会话；
- 未经验证的批量签名；
- 绕过签名端确认的“免密支付”。

---

## 2. 总体架构

```
┌──────────────────────────────┐
│ Phone A 主 App（在线）        │
│ 资产 / 发送 / dApp / 活动     │
│ RPC / 交易组装 / 广播         │
│ watch-only / 身份密钥 P-256   │
└──────────────┬───────────────┘
               │ sign-request / sign-response
               │ QR / BLE / Local Transport
               ▼
┌──────────────────────────────┐
│ Phone B 签名端（离线）        │
│ 信封 / TEE / YubiKey / PIN    │
│ 独立解析 / 展示 / 认证 / 签名 │
└──────────────────────────────┘
```

### 2.1 核心技术决策

| 决策 | 内容 |
|---|---|
| 密钥保存 | seed 密文信封；KEK 由因子临时派生，不保存 |
| Mode A | TEE / Secure Enclave + 系统锁屏凭证 + 支付 PIN |
| Mode B | YubiKey 5 NFC `hmac-secret`（或 PIV 9D RSA）+ YubiKey 认证 + 支付 PIN |
| 签名 | 主 App 仅用 P-256 身份密钥签 `sigA`；链上签名只能由签名端完成 |
| 请求绑定 | `walletId` + `account(path/address)` + `chainId` + `requestId` |
| 响应校验 | `sigB`、`signerAddress`、`signedTx` 字段、签名恢复地址 |
| 离线原则 | 签名端默认不联网；Android 不申请 `INTERNET`；iOS 不实现网络请求 |
| 传输 | 同步协议；QR（UR / bc-ur）、BLE（Noise）、同机 Local Transport |

---

## 3. 仓库结构与文档地图

当前只包含文档与 schema，代码将在 Phase 1 开始后加入。

```
wallet/
├── README.md                     # 总索引
├── DEVELOPMENT.md                # 本文档
├── docs/
│   └── local-transport.md        # 同机双 App 通信与校验
├── signer/
│   ├── README.md
│   └── docs/
│       ├── signer-implementation.md
│       ├── protocol.md
│       ├── protocol/
│       │   ├── sign-request.schema.json
│       │   ├── sign-response.schema.json
│       │   └── watch-only.schema.json
│       ├── envelope.schema.json
│       ├── signer-ui.md
│       ├── hardware-verification.md
│       ├── chain-support.md
│       ├── dapp-integration.md
│       └── gap-analysis.md
└── main/
    ├── README.md
    └── docs/
        ├── main-app.md
        └── main-app-ui.md
```

### 3.1 文档职责

| 文档 | 用途 |
|---|---|
| [README.md](README.md) | 项目总览与文档地图 |
| [DEVELOPMENT.md](DEVELOPMENT.md) | 总开发计划、阶段、质量门禁 |
| [docs/local-transport.md](docs/local-transport.md) | 同机双 App IPC 与校验 |
| [signer/docs/signer-implementation.md](signer/docs/signer-implementation.md) | 签名端实现基线 |
| [signer/docs/protocol.md](signer/docs/protocol.md) | 协议字段、签名、错误码 |
| [signer/docs/protocol/*.schema.json](signer/docs/protocol/) | 请求 / 响应 / watch-only schema |
| [signer/docs/envelope.schema.json](signer/docs/envelope.schema.json) | seed 信封 schema |
| [signer/docs/signer-ui.md](signer/docs/signer-ui.md) | 签名端 UI |
| [signer/docs/hardware-verification.md](signer/docs/hardware-verification.md) | 硬件验证计划 |
| [signer/docs/chain-support.md](signer/docs/chain-support.md) | 链 / 代币支持 |
| [signer/docs/dapp-integration.md](signer/docs/dapp-integration.md) | dApp 接入 |
| [main/docs/main-app.md](main/docs/main-app.md) | 主 App 实现基线 |
| [main/docs/main-app-ui.md](main/docs/main-app-ui.md) | 主 App UI |

> 协议的唯一事实来源：`signer/docs/protocol.md` 与 `signer/docs/protocol/*.schema.json`。  
> 任何字段变更必须同时更新 schema、主 App、签名端和测试向量。

---

## 4. 工作流与职责

| 工作流 | 范围 | 主要交付 |
|---|---|---|
| Protocol | `sign-request` / `sign-response` / watch-only / 错误码 / CDDL / schema | 协议版本、测试向量 |
| Shared Core | Rust 密码学、信封、BIP32、secp256k1、EIP-155/1559、EIP-712、清零 | `wallet-core` crate |
| Signer App | Android / iOS 签名端，TEE / YubiKey / 信封 / 交易解码 / UI | Signer APK / IPA |
| Main App | Android / iOS 主 App，watch-only / RPC / 交易构造 / dApp / 广播 | Main APK / IPA |
| Transport | QR / BLE / Local Transport / 配对 | 传输实现与测试 |
| Hardware | YubiKey FIDO2 / PIV、StrongBox、Secure Enclave | 验证报告 |
| QA & Security | 负向测试、fuzz、截图/悬浮窗、审计、依赖审计 | 测试报告、审计报告 |
| Release | 版本、签名、SBOM、可复现构建、发布说明 | 发布包 |

---

## 5. 技术栈与实现约定

### 5.1 共享核心

- **Rust**：钱包核心，供 Android / iOS 通过 JNI / FFI 调用。
- 依赖选择以“公开审计、持续维护、无网络、许可证清晰”为准：
  - Argon2id、HKDF、SHA-256、AES-GCM / XChaCha20-Poly1305；
  - BIP39、BIP32、libsecp256k1；
  - `zeroize`、CSPRNG、EIP-155 / EIP-1559 / EIP-712 编解码。
- **不自研密码学**；所有实现跑官方向量 + 负向测试 + fuzz。
- seed / KEK / 私钥只在原生层短暂存在；UI 层不接触。

### 5.2 客户端

- **Android**：Kotlin + Jetpack Compose + Material 3 定制主题（Graphite Vault）；Keystore / StrongBox；BiometricPrompt + CryptoObject；CameraX；NFC；BLE；签名端不申请 `INTERNET`。
- **iOS**：Swift + SwiftUI；Secure Enclave；Keychain；Core NFC；AVFoundation；CoreBluetooth。
- **不使用 WebView 作为签名 / 审核 / PIN 输入主界面**；内置 dApp 浏览器后置，且必须清晰展示 URL。
- 动态取色关闭（`dynamicColor = false`），统一 Graphite Vault 色板。
- 依赖锁定、SBOM、可复现构建；不接广告 / 遥测 SDK。

### 5.3 协议与传输

- `sign-request` / `sign-response`：确定性 CBOR（RFC 8949 core deterministic encoding）；
- QR：UR / bc-ur 多帧；
- BLE：Noise 框架（`Noise_XX_25519_ChaChaPoly_SHA256` 或等价）+ 应用层签名；
- Local：Android 显式 Activity + 签名级权限；iOS App Group + Universal Link；细节见 [local-transport.md](docs/local-transport.md)；
- 所有通道都不可信；以 `sigA` / `sigB`、`requestId`、过期时间、字段核验为准。

---

## 6. 分阶段开发计划

### Phase 0：验证与基础

目标：把不确定性变成可验证结果。

- 冻结协议 v1（JSON Schema / 可选 CDDL）。
- 硬件能力验证（按 [hardware-verification.md](signer/docs/hardware-verification.md)）：
  - YubiKey FIDO2 `hmac-secret` over NFC（Android / iOS）；
  - YubiKey PIV 9D RSA-2048 OAEP；
  - Android StrongBox + `DEVICE_CREDENTIAL` + CryptoObject；
  - iOS Secure Enclave + device passcode；
  - NFC / BLE / QR 的物理测试。
- Rust core 骨架：信封、KDF、AEAD、BIP32、secp256k1、EIP-155 / 1559、EIP-712。
- 建立测试向量（envelope、request/response、derivation、signing）。
- 建立 CI、依赖锁定、SBOM 基线。

**退出标准：** 硬件验证报告完成；核心测试向量通过；协议 schema 校验通过。

### Phase 1：签名端 Mode B + 主 App 最小闭环

目标：完成一笔真实端到端交易（测试网 / 主网小额）的签名与广播。

**签名端：**

- Mode B：YubiKey FIDO2 `hmac-secret` + 支付 PIN；
- seed 信封、AEAD、BIP32、secp256k1；
- `sign-request` 校验、交易解析、展示、签名、`sigB` 响应；
- 退款 / 拒绝 / 过期 / 错误码；
- 二维码请求 / 响应。

**主 App：**

- 配对 + watch-only 导入；
- Ethereum / Base / Arbitrum / Optimism / Polygon（可先 2–3 条）；
- 原生币与 ERC-20 余额；
- 接收地址与二维码；
- 发送 ETH / ERC-20；
- 二维码 `sign-request` 显示与响应扫描；
- `ResponseVerifier`（`sigB`、地址、字段、签名恢复、txHash）；
- 广播与活动状态；
- RPC 池、`eth_chainId` 校验、地址簿基础版。

**退出标准：** 端到端测试通过；地址不匹配、摘要不一致、响应篡改、签名错误全部阻断；主 App 无 seed。

### Phase 2：Mode A、恢复与安全加固

- Mode A：Android StrongBox / iOS Secure Enclave + 设备凭证 + 支付 PIN；
- Attestation 校验、密钥失效处理；
- 恢复流程：忘记 PIN、丢失 YubiKey、丢失手机、第二把 YubiKey、模式迁移、备份导入导出、安全擦除；
- 运行时加固：防截屏、隐藏悬浮窗、防 tapjacking、内存清零、时钟篡改处理、无日志泄漏；
- 主 App：多账户、链列表管理、自定义 token、垃圾 token 过滤、RPC 备选；
- 硬件回归测试。

**退出标准：** 恢复演练通过；安全加固清单通过；Mode A / B 在不同机型上可用。

### Phase 3：dApp、BLE 与同机 Local Transport

- 主 App：WalletConnect v2 / 深度链接 / 可选内置浏览器；
- 签名端：`eth_signTypedData_v4`、`personal_sign` 独立审核页；
- `source` / `kind` 正式启用；`eth_sign` 拒绝；
- BLE：GATT、Noise 会话、分片、超时；
- 同机 Local Transport：Android Activity 签名权限、iOS App Group + Universal Link；
- dApp 会话安全、origin 展示、模拟结果标注；
- 同机配对流程。

**退出标准：** dApp 请求端到端；BLE 与 Local Transport 均可完成签名；同机模式安全测试通过。

### Phase 4：链 / 代币扩展与智能账户

- EVM 扩展：BNB Chain、Avalanche C、Gnosis、Linea、Scroll、zkSync Era 等；
- 特殊交易：EIP-7702 授权列表、zkSync 自定义类型、OP deposit 拒绝；
- 离线可信元数据包：token / 合约 / selector / 链 registry；
- 交易影响清单：multicall、代理合约、Permit2；
- 非 EVM 第一优先：Bitcoin、Solana、Tron、Cosmos；
- 智能账户：P-256 智能账户、EntryPoint、EIP-1271、session key；
- Safe / 多签、审计与性能优化。

**退出标准：** 每条新链有测试向量、解码器 fuzz、地址/费用/重放测试；智能账户合约经过审计。

---

## 7. 质量门禁

### 7.1 每个 Phase 的 Definition of Done

- 功能：对应文档中的流程全部通过；
- 协议：字段变更已同步 schema / 主 App / 签名端 / 测试向量；
- 测试：单元、集成、负向、故障注入、跨平台；
- 安全：无 seed 泄漏、无未校验广播、无自动签名；
- 文档：README / protocol / UI / 测试计划同步更新；
- 评审：至少一人代码评审；高风险改动需安全复核。

### 7.2 不可违反的红线

- 主 App 中不得出现 seed / 私钥 / KEK；
- 签名端不得在未展示交易、未完成用户确认时签名；
- 无 `sigA` / `sigB` 校验不处理请求 / 响应；
- `signedTx` 未与请求字段核对不得广播；
- 不提供助记词复制、截屏、日志输出；
- 不用第三方遥测 / 远程配置；不运行时下载代码。

### 7.3 测试层次

1. **密码学向量**：Argon2id、HKDF、AEAD、BIP39/BIP32、EIP-155/1559、P-256。
2. **协议**：CBOR 编解码、schema、`sigA` / `sigB`、拒绝响应、错误码。
3. **链**：交易编码、erc-20 解码、链 ID、重放、特殊交易类型。
4. **硬件**：YubiKey、StrongBox、Secure Enclave、NFC。
5. **端到端**：主 App → 传输 → 签名端 → 响应 → 广播。
6. **负向 / 故障注入**：错误 PIN、响应篡改、超时、断电、重放、恶意 token、恶意 RPC。
7. **可访问性 / 截图 / 悬浮窗**：安全 UI 测试。

---

## 8. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| YubiKey NFC `hmac-secret` 在部分机型不稳定 | Mode B 不可用 | Phase 0 硬件 spike；PIV 9D RSA 备用；不能假设可用 |
| Android 厂商 ROM 的 `DEVICE_CREDENTIAL` / StrongBox 行为差异 | Mode A 失败或降级 | 多机型测试；attestation；失败即关闭 |
| iOS 无法 per-app 断网 | 同机模式安全等级下降 | 同机模式仅作为便利模式；高价值用双机 |
| 同机双 App 受 root / 悬浮窗 / 无障碍影响 | 可诱导签名 | 安全加固、可视确认、YubiKey 触摸；高价值双机 |
| 非 EVM 链的交易模型差异大 | 范围膨胀 / 签名错误 | 链适配器隔离；每链测试向量；后置 |
| 离线签名端依赖 Phone A 提供 UTXO / blockhash / nonce | 展示端造假 | 明确标注未验证；用户核对；策略限额 |
| Token 元数据 / RPC 数据不可信 | 假代币 / 余额错误 | 签名端本地 registry；未知 token 警告；多 RPC |
| 单一 YubiKey 丢失 | 无法解锁 | 第二把 YubiKey 信封 + 助记词恢复 |
| Argon2id 在低端机型耗时 / 内存 | 体验差 / OOM | 参数基准测试；允许调低并记录 |
| 协议 / 链扩展导致 schema 漂移 | 两端不兼容 | 协议版本、schema CI、跨端测试向量 |
| 显示信任：手机屏幕可被伪造 | 高价值风险 | 明确边界；大额使用可信显示 / 硬件钱包 / 多签 |

---

## 9. 配置默认值

| 项 | 默认 |
|---|---|
| 主 App 身份密钥 | P-256，TEE / Secure Enclave |
| 签名端模式 | Mode A / Mode B；Mode B 优先实现 |
| 派生路径 | `m/44'/60'/0'/0/0` |
| 请求有效期 | 300 秒 |
| 最大请求 / 响应 | 64 KiB / 128 KiB |
| 二维码 | UR / bc-ur |
| BLE | `Noise_XX_25519_ChaChaPoly_SHA256` 或等价 |
| Argon2id | m=131072 KiB, t=3, p=1（按机型调整） |
| 支付 PIN | ≥8 位，字母数字优先 |
| 自动锁定 | 60 秒 |
| 签名端 Android 权限 | 不申请 `INTERNET` |
| 配对 | P-256 身份密钥 + 指纹人工核对 |

---

## 10. 当前状态与下一步

### 已完成（文档层）

- 签名端实现文档、信封与协议 schema；
- 主 App 实现与 UI 文档；
- 同机 Local Transport 文档；
- UI / 链支持 / dApp / 缺口分析 / 硬件验证计划；
- 项目已整理为 `wallet/` 单仓库结构。

### 待开始（工程层）

1. **Phase 0**：
   - 执行 [hardware-verification.md](signer/docs/hardware-verification.md)；
   - 建立 Rust core 与测试向量；
   - 确认协议 v1 冻结。
2. **Phase 1**：
   - 签名端 Mode B MVP；
   - 主 App watch-only + send + QR；
   - 至少 Ethereum + 一条 L2 的端到端测试。
3. **安全准备**：
   - 代码审计范围、依赖审计、SBOM；
   - 移动端安全测试用例；
   - 恢复演练脚本。

### 立即要做的 5 件事

1. 用 `hardware-verification.md` 跑 YubiKey / StrongBox / Secure Enclave 测试报告；
2. 建 Rust `wallet-core`，先实现信封 + Argon2id + HKDF + AEAD + BIP32 + secp256k1；
3. 写协议测试向量与 CBOR / schema 校验测试；
4. 实现签名端 Mode B + 主 App Phase 1 的最小闭环；
5. 统一代码仓库、CI、依赖锁定、SBOM。
