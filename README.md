# wallet

加密钱包双端项目文档：**主 App（Phone A / 展示端）** 与 **签名端（Phone B / 授权端）**。

- 主 App 在线，不保存 seed / 私钥，负责展示、交易组装、dApp 接入、广播；
- 签名端离线，保存 seed 密文信封与硬件因子，负责独立解析、确认、签名；
- 两端通过统一的 `sign-request` / `sign-response` 协议沟通，传输可以是二维码、BLE 或同机 Local Transport。

## 从这里开始

- [DEVELOPMENT.md](DEVELOPMENT.md) — **总开发文档**：整体架构、模块边界、阶段计划、质量门禁、风险与文档索引
- [docs/local-transport.md](docs/local-transport.md) — 同机双 App 通信与校验

## 子项目

### 签名端（Phone B）

- [signer/README.md](signer/README.md)
- [signer/docs/signer-implementation.md](signer/docs/signer-implementation.md) — 签名端实现主文档
- [signer/docs/protocol.md](signer/docs/protocol.md) — 请求 / 响应 / watch-only 协议
- [signer/docs/protocol/sign-request.schema.json](signer/docs/protocol/sign-request.schema.json)
- [signer/docs/protocol/sign-response.schema.json](signer/docs/protocol/sign-response.schema.json)
- [signer/docs/protocol/watch-only.schema.json](signer/docs/protocol/watch-only.schema.json)
- [signer/docs/envelope.schema.json](signer/docs/envelope.schema.json) — seed 信封 schema
- [signer/docs/signer-ui.md](signer/docs/signer-ui.md) — 签名端 UI 与功能
- [signer/docs/hardware-verification.md](signer/docs/hardware-verification.md) — 硬件能力验证计划
- [signer/docs/chain-support.md](signer/docs/chain-support.md) — 链 / 代币支持规划
- [signer/docs/dapp-integration.md](signer/docs/dapp-integration.md) — dApp 接入方案
- [signer/docs/gap-analysis.md](signer/docs/gap-analysis.md) — 缺口分析

### 主 App（Phone A）

- [main/README.md](main/README.md)
- [main/docs/main-app.md](main/docs/main-app.md) — 主 App 实现主文档
- [main/docs/main-app-ui.md](main/docs/main-app-ui.md) — 主 App UI 与功能

## 总览

```
Phone A（在线）                         Phone B（离线）
┌──────────────────────┐  QR / BLE /   ┌──────────────────────┐
│ 展示余额 / 组装交易   │  Local        │ 独立解析 / 认证 / 签名 │
│ dApp / 广播          │ ◀──────────▶ │ seed 信封 / TEE / YubiKey │
└──────────────────────┘                └──────────────────────┘
```

## 关键安全原则

1. 主 App 不保存 seed / 私钥，不提供助记词导入，不执行任何签名。
2. 签名端不信任主 App 的 `viewerSummary`，必须自己解码交易。
3. 请求必须绑定 `walletId` + `account` + `chainId`，响应必须验证 `sigB` 与 `signedTx`。
4. 签名端所有模式都要求支付 PIN；Mode A 使用 TEE + 锁屏凭证；Mode B 使用 YubiKey + 认证 + 支付 PIN。
5. `requestId` 去重、过期时间、链白名单；原始交易未通过字段核对绝不广播。
6. 同机 Local Transport 只是便利通道，不提供 air-gap；高价值资产优先双机。

## 状态

- 版本：0.1（设计基线）
- 日期：2026-12-18
- Phase 0 · Increment 1（`wallet-cbor` / `wallet-core` / `wallet-protocol` / CI）已合并（`26d89e5`），main CI 全绿含 SBOM
- Phase 0 · Increment 2（`wallet-chain`：BIP39/BIP32 + EVM 地址 + RLP + EIP-155/1559）已合并（`7e81ecd`）
- Android 签名端 A1（`signer/android` Compose 原型 + `crates/wallet-jni` Rust JNI + Keystore 信封 APK）已实现，等待人工核验
- 人工核验清单：[docs/verification/phase-0-android-signer-1.md](docs/verification/phase-0-android-signer-1.md)；APK artifact：`kp-wallet-signer-debug-apk`
- 下一步：Android A2（二维码扫描 + 请求审核 + 签名 + DEVICE_CREDENTIAL/attestation）与 EIP-712/交易解码增量
