# wallet-signer

加密钱包「签名端」（Phone B，亦称授权端 / 验证签名端）实现文档项目。

本项目保存签名端的实现基线：密钥存储模式、TEE / Secure Enclave / YubiKey 因子、密文信封格式、交易请求校验、签名流程、传输协议、状态机、威胁模型与测试计划。

## 文档

- [docs/signer-implementation.md](docs/signer-implementation.md) — 签名端完整实现文档（主文档）
- [docs/protocol.md](docs/protocol.md) — 请求 / 响应 / watch-only 协议与错误码
- [docs/protocol/sign-request.schema.json](docs/protocol/sign-request.schema.json) — 签名请求 schema
- [docs/protocol/sign-response.schema.json](docs/protocol/sign-response.schema.json) — 签名响应 / 拒绝响应 schema
- [docs/protocol/watch-only.schema.json](docs/protocol/watch-only.schema.json) — watch-only 导出 schema
- [docs/signer-ui.md](docs/signer-ui.md) — 签名端 UI、页面与功能清单
- [docs/hardware-verification.md](docs/hardware-verification.md) — YubiKey / StrongBox / Secure Enclave 验证计划
- [docs/chain-support.md](docs/chain-support.md) — 支持链范围、链注册表与扩展规划
- [docs/dapp-integration.md](docs/dapp-integration.md) — dApp 接入位置、请求协议与安全边界
- [docs/gap-analysis.md](docs/gap-analysis.md) — 签名端缺口分析与优先级
- [docs/envelope.schema.json](docs/envelope.schema.json) — seed 密文信封 JSON Schema

## 术语

| 术语 | 含义 |
|---|---|
| 展示端 / Phone A | 在线端：展示地址与余额、组装交易、广播交易 |
| 签名端 / Phone B | 离线签名端：校验请求、管理密钥、解析交易、执行签名 |
| YubiKey 5 NFC | 物理安全密钥：FIDO2 `hmac-secret`、PIV 9D/9C |
| seed 信封 | 本地保存的 seed 密文及其 KDF / factor 元数据 |
| 支付 PIN | 钱包层知识因子，经 Argon2id 进入 KEK |
| 展示端摘要 | Phone A 提交的人话摘要，签名端不信任，只用于交叉比对 |

## 当前状态

- 版本：0.1（设计基线）
- 日期：2026-12-17
- 范围：实现文档，尚未进入代码实现
- 下一步：按主文档第 14 节实施顺序落地 Mode B 原型

## 关联项目

- 总项目：[wallet](../README.md)
- 总开发文档：[DEVELOPMENT.md](../DEVELOPMENT.md)
- 同机传输：[local-transport.md](../docs/local-transport.md)
- [wallet/main](../main/README.md) — 主 App（Phone A / 展示端）实现与 UI 文档
