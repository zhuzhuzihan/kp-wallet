# 签名端缺口分析

- 版本：0.1
- 日期：2026-12-17
- 依据：当前 `signer/` 项目文档与 schema
- 目标：在进入编码前，列出签名端仍需补齐的协议、安全、流程和工程项

> 2026-12-17 更新：1.1 wallet/account 绑定、1.2 请求/响应 schema、1.3 watch-only 导出、1.5 运行时安全加固、1.6 恢复与生命周期已写入文档；1.4 已形成硬件验证计划，仍待实测；1.7 代码、测试向量与原型仍未开始。

---

## 0. 总体判断

当前文档已经覆盖：

- seed 信封与 KEK 派生；
- Mode A / Mode B 因子；
- 请求解析、交易展示、签名流程；
- 二维码 / BLE 传输概览；
- UI 页面与组件；
- 链支持规划；
- dApp 接入位置；
- 威胁模型与测试计划。

**主要缺口集中在：**

1. 请求协议缺少钱包 / 账户绑定；
2. 请求 / 响应 / 拒绝协议没有正式 schema 与错误码；
3. Watch-only 导出和配对信息不完整；
4. 硬件能力（NFC hmac-secret、PIV RSA、StrongBox、SE）还没有验证报告；
5. 恢复、换机、丢 YubiKey、第二把 YubiKey、模式迁移缺少完整 UI 流程；
6. 运行时安全加固（悬浮窗、无障碍、时钟、内存、attestation）细节不足；
7. 目前只有文档和信封 schema，没有代码、测试向量和原型。

---

## 1. P0：开始实现前必须补

### 1.1 请求缺少钱包 / 账户绑定（关键）

当前请求只有 `chainId`、`tx` / `typedData`，没有说明：

- 用哪个 `walletId`；
- 用哪个账户索引 / 派生路径；
- 期望的 `from` 地址是什么。

多钱包或多账户时，签名端无法判断该用哪个 seed / 哪个派生路径，可能用错身份签名。

**建议补充字段：**

```json
{
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "account": {
    "index": 0,
    "path": "m/44'/60'/0'/0/0",
    "address": "0x1111111111111111111111111111111111111111"
  },
  "chainId": 1,
  "tx": {},
  "kind": "transaction",
  "sigA": "p256:base64..."
}
```

**签名端规则：**

- 根据 `walletId` 找到对应信封；
- 按 `account.index` / `path` 派生地址；
- 派生结果必须等于 `account.address`；
- dApp 的 `from` 必须等于该地址；
- 不匹配直接拒绝。

### 1.2 请求 / 响应 / 拒绝没有正式 schema

当前只有 `envelope.schema.json`，缺少：

- `sign-request` 的 CBOR CDDL / JSON Schema；
- `sign-response` 的 schema；
- 拒绝响应（用户拒绝、过期、链不支持、摘要不一致、硬件不可用）；
- 错误码枚举；
- `kind`：`transaction` / `typedData` / `message` / `batch`；
- `source`：`viewer` / `dapp` / `system`；
- request 幂等与重复提交处理；
- 响应签名 `sigB` 的正式字段和校验规则；
- 版本升级与未知字段拒绝策略。

**建议：**

- 增加 `docs/protocol/` 下的 CDDL 和 JSON Schema；
- 增加错误码表；
- 拒绝时返回带 `requestId`、`reasonCode`、`sigB` 的响应；
- 签名端不得只处理成功路径。

### 1.3 Watch-only 导出缺失

Phone A 展示余额、组装交易，需要知道地址 / xpub；当前配对流程只交换身份公钥，没有 watch-only 账户描述。

**需要增加：**

- 配对时或后续导出 `walletId`、地址、xpub、账户索引、链；
- 明确隐私提示（xpub 会暴露该账户全部地址）；
- 支持按账户 / 按链导出；
- 只导出公开信息，不导出 seed / 私钥；
- 提供地址二维码作为收款入口。

### 1.4 硬件能力验证

以下能力目前是设计假设，需要做硬件 spike 并留报告：

| 能力 | 验证点 |
|---|---|
| YubiKey FIDO2 hmac-secret over NFC | Android / iOS 能否稳定 MakeCredential / GetAssertion，PIN + 触摸，返回 32 字节 |
| YubiKey PIV 9D RSA-2048 OAEP | 解密 shard 是否可用、touch/PIN 策略、NFC 稳定性 |
| Android StrongBox + auth-per-use | `DEVICE_CREDENTIAL` + CryptoObject 在目标 API 级别、厂商 ROM 上是否可用 |
| iOS Secure Enclave + device passcode | 访问控制、提示行为、换机/卸载后的密钥状态 |
| NFC 天线位置 / 识别率 | 不同手机壳、不同型号的贴卡成功率 |
| YubiKey PIN / PUK / 重试 | FIDO2 PIN 锁定、PIV PIN/PUK 流程与恢复路径 |

### 1.5 运行时安全加固细节

需要把以下项落到实现规范：

- Android：`FLAG_SECURE`、`setHideOverlayWindows`、`filterTouchesWhenObscured`、禁止备份、校验 Keystore 密钥 attestation；
- iOS：防截屏、屏幕录制检测、Secure Enclave 访问控制、Keychain 清理；
- 无障碍服务 / 屏幕阅读器与安全 PIN 键盘的冲突策略；
- 内存清零、禁用 core dump、避免种子进入托管堆 / 日志 / 崩溃报告；
- 本地时钟可被修改：过期时间校验只能作为防重放的一部分，必须同时依赖 `requestId` 去重；
- 应用更新签名、可复现构建、依赖审计；
- 检测到 root / 越狱 / 异常安全环境时的降级或拒绝策略。

### 1.6 恢复与生命周期流程

目前只有原则，缺少完整流程：

- 忘记支付 PIN：只能通过助记词恢复，不能重置；
- 丢失 YubiKey：备用 YubiKey 信封 / 助记词恢复；
- 丢失手机：Mode A 只能助记词恢复，Mode B 可导入信封（可移植模式）；
- 第二把 YubiKey 的 enrollment、测试、替换流程；
- Mode A ↔ Mode B / 混合模式迁移；
- 信封导出 / 导入、备份验证、恢复演练；
- 删除钱包 / 清空设备的安全擦除流程；
- 换机后重新配对 Phone A、重新导出 watch-only 信息。

### 1.7 工程 scaffold 与测试向量

当前仓库只有文档，没有代码。进入实现前还需要：

- Rust core crate：envelope、KDF、AEAD、BIP32、secp256k1、EIP-155/1559、EIP-712、清零；
- Android / iOS 壳工程；
- 统一测试向量（JSON）与跨平台一致性测试；
- 解码器负向测试与 fuzz；
- 硬件-in-the-loop 测试计划；
- CI、依赖锁定、SBOM、可复现构建；
- 代码审计与移动端安全测试。

---

## 2. P1：功能补全

| 功能 | 当前状态 | 需补内容 |
|---|---|---|
| Watch-only 导出 | 仅在 backlog | 配对协议、导出 UI、隐私提示 |
| 地址簿与投毒检测 | backlog | 本地地址簿、首次收款警告、相似地址检测 |
| 本地安全护栏 | backlog | 单笔 / 日累计 / 手续费上限、合约白名单 |
| 交易影响清单 | backlog | multicall、代理合约、Permit2、EIP-7702 授权列表 |
| 离线可信元数据包 | backlog | token/合约/selector registry、签名更新、版本号 |
| 安全体检与恢复演练 | backlog | 备份检查、第二把 YubiKey、硬件状态、恢复抽检 |
| dApp 接入 | 已有方案文档 | 请求 schema 集成、Phone A 模块、Phone B 的 `source` 展示与消息签名页 |
| 多钱包 / 多账户 | advanced | 请求绑定、派生索引、切换 UI |
| EIP-7702 / special tx | chain 文档 | 授权列表解析、zkSync 自定义类型、OP deposit 拒绝 |
| Session key / AA | 方案级 | EntryPoint、账户合约、P-256 验证、EIP-1271 具体规范 |
| Safe / 多签 | 可选 | SafeTxHash、签名收集、展示 |
| 非 EVM 链适配器 | 方案级 | BTC/SOL/TRON/Cosmos 适配器与测试向量 |
| BLE 传输 | 方案级 | GATT UUID、Noise 参数、分片、异常恢复 |
| 错误与拒绝响应 | 缺口 | reason code、用户可读错误、审计记录 |

---

## 3. P2：可选增强

- Duress / decoy wallet；
- 审计日志加密导出与签名；
- USB-C YubiKey 传输；
- 多语言、无障碍、高对比主题；
- EIP-5792 批量请求；
- Safe / 多签协同；
- Cardano / Polkadot / Starknet 等高复杂度链。

---

## 4. 建议的下一步

1. **先补协议字段**：`walletId` + `account` + `from` 校验，并写 `sign-request` / `sign-response` 的 CDDL 与 JSON Schema。
2. **做硬件 spike**：YubiKey FIDO2 NFC、PIV 9D RSA、Android StrongBox、iOS Secure Enclave。
3. **补恢复 UI 流程**：忘记 PIN、丢 YubiKey、换机、第二把 YubiKey、模式迁移。
4. **建立 Rust core + 测试向量**：先实现 Mode B 信封加解密和 secp256k1 签名，再接 UI。
5. **补齐 watch-only 导出与配对**：没有它，Phone A 无法正确展示余额和组装交易。
6. **将 dApp `source` 与 `kind` 合入主协议**：避免 dApp 接入文档与核心协议脱节。
