# Phase 0 · Increment 1 — Human Verification Gate

- 状态：等待人工核验（CI 通过 + Reviewer 复核后填写结论）
- 分支：`feat/phase0-increment-1` → `main`
- 关联任务：task-1（wallet-core 信封）、task-2（CBOR + 协议）、task-3（CI/供应链）、task-4（独立复核）
- 设计依据：[DEVELOPMENT.md](../../DEVELOPMENT.md)、[protocol.md](../../signer/docs/protocol.md)、[signer-implementation.md](../../signer/docs/signer-implementation.md)、[envelope.schema.json](../../signer/docs/envelope.schema.json)

## 1. 本增量范围（已完成/待核验）

| 项 | 交付物 | 是否本增量 |
|---|---|---|
| 确定性 CBOR 编解码（RFC 8949 core deterministic） | `crates/wallet-cbor` | 是 |
| seed 信封：Argon2id + HKDF + AEAD + AAD + SeedPayload | `crates/wallet-core` | 是 |
| sign-request / sign-response / watch-only 类型与签名 | `crates/wallet-protocol` | 是 |
| `sigA` / `sigB`（P-256、low-S、域分离） | `crates/wallet-protocol` | 是 |
| 请求结构校验、过期、ReplayCache、来源/方法规则 | `crates/wallet-protocol` | 是 |
| CI：fmt / clippy / test / schema / supply-chain / lockfile / SBOM | `.github/workflows/ci.yml` | 是 |
| BIP39 / BIP32 / secp256k1 / EIP-155 / EIP-1559 / EIP-712 | `crates/wallet-core`（下一增量） | 否 |
| 交易解码 / ERC-20 / 盲签防护 | `wallet-protocol`（下一增量） | 否 |
| YubiKey / StrongBox / Secure Enclave 真机验证 | `docs/verification/hardware-*.md`（下一增量） | 否 |

## 2. 核验前置条件（人工逐项打勾）

- [ ] PR 已创建，`gh pr checks` 显示全部 required checks 绿色
- [ ] `Cargo.lock` 已由 lockfile job 产物提交进分支
- [ ] `cargo fmt --all -- --check` 通过
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` 通过
- [ ] `cargo test --workspace --all-targets` 全部通过（当前基线：101 项）
- [ ] `cargo deny check advisories bans licenses sources` 通过（无未处理 advisory）
- [ ] `schema` job 通过（4 个 schema 文件均通过 Draft 2020-12 校验）
- [ ] SBOM 生成策略已确认：`sbom` job 仅在 `push main` / `workflow_dispatch` 运行；合并后确认 artifact `sbom-cyclonedx` 生成成功（PR 阶段不运行）
- [ ] CI 工作流审查：`permissions: contents: read`、无 `pull_request_target`、无仓库 Secrets 进入 PR job

## 3. 信封核心核验（wallet-core）

- [ ] Argon2id 默认参数 `m=131072 KiB, t=3, p=1, L=32`，测试使用已知向量
- [ ] HKDF-SHA256 输入顺序与文档一致：
  - `tee+pin`: `k_tee || k_pin`, info `kp-wallet/kek/a/v1`
  - `yubikey+pin`: `k_hw || k_pin`, info `kp-wallet/kek/b/v1`
  - `tee+yubikey+pin`: `k_tee || k_hw || k_pin`, info `kp-wallet/kek/ab/v1`
- [ ] AAD 字段集合与顺序无关（确定性 CBOR map 排序）：`v, walletId, mode, kdf, factors, meta, aead.alg, aead.nonce`
- [ ] 篡改 AAD 中任意头字段 → AEAD 解密失败（fail closed），无回退算法
- [ ] AES-256-GCM nonce=12B/tag=16B；XChaCha20-Poly1305 nonce=24B
- [ ] 信封 schema：`additionalProperties=false`、未知版本/模式/算法拒绝
- [ ] SeedPayload 布局 `[v=1][seed_len u16 BE][seed][flag u8][pass_len u16 BE][pass]`，长度边界与尾随字节拒绝
- [ ] 秘密类型 `Debug` 脱敏；错误信息不含 seed/PIN/KEK；drop 时 zeroize
- [ ] 无 `unsafe`，或每处 `unsafe` 有安全注释

## 4. 冻结决议

- [ ] 已阅读并确认 [docs/decisions/phase-0-freeze.md](../decisions/phase-0-freeze.md) 中 D1–D9 的保守解释（预哈希、watch-only 域、公钥编码、AAD 结构、结构校验、ReplayCache、CBOR 严格性、下一增量绑定）

## 5. 协议核验（wallet-protocol + wallet-cbor）

- [ ] 确定性 CBOR：最短整数/长度、map key 按 RFC 8949 §4.2.1 确定性编码的字节序排序、拒绝重复 key/不定长/标签/浮点/尾随/非最短
- [ ] 请求上限 64 KiB、响应上限 128 KiB（单项上限 128 KiB，80 KiB `signedTx` 往返有测试）；未知字段拒绝
- [ ] `sigA` 预哈希签名决策已记录：签名对象为 `SHA-256("kp-wallet/request/v1" || CBOR(req\\sigA))` 的 32 字节摘要，ECDSA P-256 直接签摘要（不二次哈希）
- [ ] `sigB` 域分离字符串为 `kp-wallet/response/v1`；签名格式 `p256:<base64url-no-pad>`，64 字节 `r||s`，low-S 强制
- [ ] 高-S 签名、错误前缀、错误长度、尾随字节全部拒绝
- [ ] 校验顺序与 protocol.md §6 一致；失败映射到 17 个 `reasonCode` 之一
- [ ] `requestId` 单次使用、TTL 有界、重放拒绝；过期 / 时钟偏差有测试
- [ ] dApp：`origin`+`method` 必填；`eth_sign` 拒绝；允许列表按文档
- [ ] `account.address` 与派生地址绑定检查存在（派生本身在下一增量接入）
- [ ] `viewerSummary` 仅用于交叉比对，不作为安全依据
- [ ] 拒绝响应同样带 `sigB`，并经验签

## 6. 安全红线对照（DEVELOPMENT.md §7.2）

- [ ] 主 App / 本增量代码中没有 seed 恢复入口相关实现（本增量仅 core）
- [ ] 没有未校验的 `signedTx` 广播路径（本增量尚未含广播）
- [ ] 无遥测 / 远程配置 / 运行时下载
- [ ] 依赖锁文件存在，依赖审计通过
- [ ] 测试覆盖负向路径：篡改、重放、过期、未知字段、超长、拒绝签名

## 7. 人工核验结论

- 核验人：________________
- 日期：________________
- 结论：`[ ] 通过，允许合并` / `[ ] 退回修改（见 PR 评论）`
- 备注：

> 合并前必须由人工核验本清单并在 PR 上 approve；CI 不自动合并。下一增量（BIP39/BIP32 + secp256k1 + EIP-155/1559/712）仅在本次合并后开始。
