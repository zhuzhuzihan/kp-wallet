# wallet-main

加密钱包「主 App」（Phone A，展示端 / 交易组装端 / dApp 网关）实现文档项目。

主 App 不保存 seed 或私钥，不执行签名；它是在线展示与请求发起端，最终签名由同仓库 `signer/` 中的签名端（Phone B）完成。

## 文档

- [docs/main-app.md](docs/main-app.md) — 主 App 完整实现文档（主文档）
- [docs/main-app-ui.md](docs/main-app-ui.md) — 主 App UI 页面、组件与功能清单

## 关联项目

- 总项目：[wallet](../README.md)
- 总开发文档：[DEVELOPMENT.md](../DEVELOPMENT.md)
- 同机传输：[local-transport.md](../docs/local-transport.md)
- [wallet/signer](../signer/README.md) — 签名端实现文档
- 共享协议：[protocol.md](../signer/docs/protocol.md)、[协议 schema](../signer/docs/protocol/)
- 链支持：[chain-support.md](../signer/docs/chain-support.md)
- dApp 接入：[dapp-integration.md](../signer/docs/dapp-integration.md)

## 术语

| 术语 | 含义 |
|---|---|
| 主 App / Phone A | 在线端：展示余额、组装交易、连接 dApp、广播交易 |
| 签名端 / Phone B | 离线端：解析请求、认证、签名 |
| watch-only | 只读账户描述：地址 / xpub / 账户路径，不含私钥 |
| 身份密钥 | Phone A 的 P-256 密钥，用于给 `sign-request` 签名 |
| 签名请求 | 由主 App 生成、交给签名端审核的 `sign-request` |
| 签名响应 | 签名端返回的 `sign-response`（含 success / rejected） |

## 当前状态

- 版本：0.1（设计基线）
- 日期：2026-12-17
- 范围：实现文档，尚未进入代码实现
- 下一步：按 [main-app.md](docs/main-app.md) 第 13 节实施顺序落地 Phase 1
