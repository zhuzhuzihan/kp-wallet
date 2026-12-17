## 概要

<!-- 这个 PR 做了什么、为什么做；关联任务 / issue。 -->

## 变更范围

- [ ] 仅修改与本任务相关的文件；未夹带无关重构
- [ ] 涉及的 crate / 目录：

## 协议与 Schema（如适用）

- [ ] `signer/docs/**/*.schema.json` 已同步更新（Draft 2020-12，`$id` 唯一，无外部 `$ref`）
- [ ] `signer/docs/protocol.md` 与 `signer/docs/signer-implementation.md` 已同步
- [ ] 测试向量已更新（`crates/*/tests/vectors`），含正向与负向用例
- [ ] `v` 版本 / 兼容性 / 未知字段拒绝规则已评估
- [ ] 主 App 与签名端文档（`main/docs/`、`signer/docs/`）已同步

## 安全红线（DEVELOPMENT.md §7.2）

- [ ] 主 App 中未引入 seed / 私钥 / KEK
- [ ] 签名端未在展示交易并完成用户确认前签名
- [ ] `sigA` / `sigB` 校验路径完整，未被绕过或降级
- [ ] `signedTx` 与请求字段核对通过前不允许广播
- [ ] 未新增助记词复制、截屏、日志输出路径
- [ ] 错误信息 / `Debug` 输出不含 seed、私钥、KEK、支付 PIN
- [ ] 未引入第三方遥测 / 远程配置 / 运行时下载代码
- [ ] 密钥材料使用后清零（zeroize），无多余拷贝
- [ ] 新增 `unsafe`（如有）已注明原因、不变量与安全性论证
- [ ] 新增依赖来自 crates.io，许可证在 `deny.toml` 允许列表内，维护状态已检查

## 测试与验证

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --workspace --all-targets`
- [ ] `python scripts/ci/validate_schemas.py`
- [ ] `cargo deny check advisories bans licenses sources`（本地已跑，或等待 CI `supply-chain`）
- [ ] 负向 / 故障注入用例已补充（篡改、重放、过期、错误签名等）
- [ ] 未在本地可执行的部分已在 PR 描述中注明（例如本地无 cargo 时以 CI 为准）

## CI 与供应链

- [ ] 未新增 / 引用仓库 secrets；PR 工作流不接触 secrets
- [ ] 工作流权限保持 `contents: read`；未引入 `pull_request_target`
- [ ] 新增 GitHub Action 已固定到 major version 并确认来源可信
- [ ] `Cargo.lock` 已提交；若为首次引导，已从 `lockfile` job 的 `cargo-lock` artifact 获取并提交（见 `docs/ci.md`）
- [ ] 未启用 auto-merge；CI 不会自动合并或自动提交

## 人工验证门（合并前由 reviewer 勾选）

- [ ] 至少一名 reviewer 已完成代码评审（Approve）
- [ ] 高风险改动（密码学、协议、密钥管理、签名流程、依赖、CI 权限）已完成安全复核
- [ ] 所有必需检查均为绿色：`fmt`、`clippy`、`test`、`schema`、`supply-chain`、`lockfile`
- [ ] 已人工确认不存在 seed / 私钥泄漏路径，不存在未校验签名或广播路径
- [ ] 由 reviewer 人工点击 Merge；未使用 auto-merge

Reviewer：
复核日期：
安全复核人（高风险改动）：
