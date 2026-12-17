# Phase 0 · Increment 1 — 独立安全复核（PR #2）

- 复核对象：`feat/phase0-increment-1` → `main`，PR #2
- 复核提交：`3803abc`（初始）+ `61dbc5d`（当前 HEAD，`p256` 0.14 安全修订，**本次按此版本复核**）
- 复核人：security-reviewer（独立复核，只读；未修改代码、测试、CI 或其它文档；未 commit/push）
- 复核日期：2026-12-18
- 结论：**APPROVE WITH COMMENTS**

## 0. 结论摘要

- 初始 PR head `3803abc` 存在 **1 项阻断问题**：GitHub Actions 必过检查 `supply-chain` 失败，`RUSTSEC-2026-0387`（`p256 0.13.2 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5` 常数时间实现存在时序可变性）。该问题已由 `61dbc5d` 修复：`p256 = "0.14"`，锁定 `p256 0.14.0 / ecdsa 0.17.1 / elliptic-curve 0.14.3 / crypto-bigint 0.7.12`，API 适配仅 `to_encoded_point` → `to_sec1_point`；原始 KAT 向量、确定性签名/摘要不变。
- `61dbc5d` 上 CI 全绿（`fmt / clippy / test / schema / supply-chain / lockfile` 全部 pass，`sbom` 按设计在 PR 阶段 skip）；本地独立复跑 `cargo test --workspace --all-targets` **99 passed / 0 failed**，`clippy -D warnings`、`fmt --check` 通过。
- 当前 HEAD 无未解决阻断项。下列问题均为非阻断（建议合并后/下一增量前处理），其中 NB-1（响应 128 KiB 上限名不副实）、NB-4（MSRV 声明过期）、NB-5（缺少 response↔request 绑定校验辅助函数）建议优先处理。

---

## 1. 阻断发现（Blocking）

### 无（当前 HEAD `61dbc5d`）

### 已解决阻断记录：RUSTSEC-2026-0387（初始 head `3803abc`）

- 严重度：High（签名路径传递依赖；合并门禁失败）
- 位置：`crates/wallet-protocol/Cargo.toml`（`p256 = "0.13"`）、`Cargo.lock`（`p256 0.13.2` / `elliptic-curve 0.13.8` / `crypto-bigint 0.5.5`）
- 证据：PR #2 运行 `50098101531` 中 `supply-chain` job 失败：
  `error[vulnerability]: Multiple timing variability issues in operations intended to be constant-time`, `ID: RUSTSEC-2026-0387`, `advisories FAILED, bans ok, licenses ok, sources ok`。该 advisory 指出减法、零计数、除法、Montgomery 乘法及 `UintRef` 相等比较等操作可能依赖秘密数据分支，可经时序/微架构侧信道泄露并与 ECDSA 私钥标量运算相关；`deny.toml` 中 `ignore = []`，未做风险接受。
- 修复（已在 `61dbc5d`）：`p256 = "0.14"`（`to_sec1_point` 适配）；依赖树 `p256 0.14.0 / ecdsa 0.17.1 / elliptic-curve 0.14.3 / crypto-bigint 0.7.12 / primeorder 0.14.0 / rfc6979 0.6.0`；`docs/decisions/phase-0-freeze.md` 新增 D10 记录。
- 复核结果：PR 运行 `50098976945` 的 `supply-chain` 绿色，日志 `advisories ok, bans ok, licenses ok, sources ok`；本地 99 项测试（含 `keys-and-digests.json` KAT 验签与摘要）通过。**已确认修复**。

---

## 2. 非阻断发现（Non-blocking）

### NB-1（Medium）响应 128 KiB 上限实际不可达，有效上限为 64 KiB

- 位置：`crates/wallet-protocol/src/lib.rs:63`（`MAX_RESPONSE_CBOR = 128 * 1024`）、`crates/wallet-protocol/src/wire.rs:193,200`；`crates/wallet-cbor/src/lib.rs:13,114-118,151-156,310-314,375-380`
- 证据：`wallet_cbor::MAX_ITEM_BYTES = 65_536` 同时作用于**根 item**（顶层 map）与每个 text/bytes 字段。`encode_struct` 与 `decode_canonical` 对 response 传入 128 KiB 上限，但任何顶层 CBOR item >64 KiB、或单个 text 字段 >64 KiB 都被 `wallet-cbor` 以 `text string length exceeds 65536 bytes` / `CBOR item exceeds 65536 bytes` 拒绝。在 `/tmp` 快照上对 `61dbc5d` 做探针：构造 `signedTx` 约 70 KB 的合法 `SignResponse`（总大小 < `MAX_RESPONSE_CBOR = 131072`），`sign_response` 与 `to_cbor` 均返回 `Err(Cbor("text string length exceeds 65536 bytes"))`。现有测试 `size_limits_and_trailing_bytes` 只用 `vec![0u8; MAX_RESPONSE_CBOR + 1]` 验证了上限常量的前置检查，未覆盖 64–128 KiB 区间的有效响应。
- 影响：契约（protocol.md §2.3 与验证清单“请求 64 KiB、响应 128 KiB”）与实现不符；大 calldata / 大 accessList / 未来 blob 交易的签名响应无法编码/签名/解码。属于 fail-closed 的功能缺陷，不构成伪造或验签绕过；普通 message/typedData 响应很小，不受影响。
- 修复（二选一，并同步文档/向量）：
  1. 将协议与代码统一为 64 KiB（`MAX_RESPONSE_CBOR = 64 * 1024`，更新 `signer/docs/protocol.md`、`docs/verification/phase-0-increment-1.md`、`size-limits.json`）；或
  2. 为 `wallet-cbor` 增加“顶层限额”参数（如 `encode_with_limit/decode_with_limit`），根 map 放宽到 128 KiB，同时保留字段级 64 KiB 限制（`signedTx` 这类大字段仍需单独定义上限），并补 64/128 KiB 边界测试。

### NB-2（Medium）CBOR map key 排序实现为 RFC 8949 §4.2.3 length-first，文档/注释错误宣称 §4.2.1 core deterministic

- 位置：`crates/wallet-cbor/src/lib.rs:1,66-69,136-141,347-355`；`docs/decisions/phase-0-freeze.md` D8（“RFC 8949 core deterministic … 编码后 key 长度→字节序”）；`signer/docs/protocol.md §2.3` 和 `signer/docs/signer-implementation.md §6.2` 均写“RFC 8949 core deterministic encoding”
- 证据：`key_order(a,b) = a.len().cmp(&b.len()).then_with(|| a.cmp(b))`。RFC 8949 §4.2.1 core deterministic 要求按确定编码的 **bytewise lexicographic** 排序；length-first 是其 §4.2.3 的可选替代。探针：`Value::Map([(Bool(false),1),(Unsigned(24),2)])` 编码得到 `a2 f4 01 18 18 02`（false 在前），而 RFC 8949 §4.2.1 应为 `a2 18 18 02 f4 01`（`24` 的编码 `0x18 0x18` 字节序小于 `false` 的 `0xf4`）。
- 影响：**当前协议与信封 AAD 全部使用 text key**；对 text key，短/长编码头部（`0x60..0x77`、`0x78/0x79`+长度字节）使 length-first 与 bytewise 顺序完全一致，因此当前 sigA/sigB/AAD 摘要不受影响、跨实现一致。但 `wallet-cbor` 是通用公开 API，含混合类型 key 测试；若未来将 CBOR 用于含非 text key 的对象，会与按 RFC 8949 §4.2.1 实现的另一端产生摘要分歧。
- 修复：二选一——(a) 把 `key_order` 改为纯 bytewise（对 text-key map 输出不变，现有 AAD/协议向量无需改动），并补混合 key 的 RFC 8949 §4.2.1 向量；或 (b) 明确文档为“RFC 8949 §4.2.3 length-first”，并把 `wallet-cbor` 的 map key 限制为 text/bytes 并在 decode 拒绝其它 key 类型。注意 D8 与 `protocol.md §2.3` 必须与代码一致。

### NB-3（Low）CBOR 解码器按声明长度预分配，可在深度报错前放大内存

- 位置：`crates/wallet-cbor/src/lib.rs:322-327`（array `Vec::with_capacity(count)`）、`333-340`（map `Vec::with_capacity(count)`）
- 证据：`len <= remaining()` 只约束 `count` 不超过剩余字节数；`size_of::<Value>() = 32`。输入 65,536 字节（33 层 `0x99` u16 数组头，每层声明 65000 个元素，其余用 null 填充）时，解码器在达到深度 33 触发 `nesting depth exceeds limit of 32` 前，每层分配约 2.08 MB，实测进程 `VmPeak` 增加 **64,016 KiB**（约 1000× 放大）。map 同理（pair 更大，`count <= remaining/2`）。
- 影响：单请求 64 KiB 可触发约 64 MB 瞬时分配；在内存受限的移动签名端重复投递可造成分配压力/延迟（需要在验签前解析）。受 `MAX_DEPTH=32`、`MAX_ITEM_BYTES` 与输入上限约束，非远程崩溃级，属健壮性问题。
- 修复：预分配改为有界初始容量（如 `Vec::with_capacity(count.min(256))` 后按需增长），或引入解码节点/字节预算；补一条“嵌套大数组快速失败且分配受控”的回归测试。

### NB-4（Medium）升级 `p256 0.14` 后工作区 `rust-version = "1.80"` 声明失真

- 位置：`Cargo.toml:11`、`crates/wallet-cbor/Cargo.toml:5`、`crates/wallet-protocol/Cargo.toml:5`（均声明 1.80）；`rust-toolchain.toml:4`（`channel = "stable"`）
- 证据：`p256 0.14.0` 的 `Cargo.toml` 为 `edition = "2024", rust-version = "1.85"`；`ecdsa 0.17.1`、`elliptic-curve 0.14.3`、`crypto-bigint 0.7.12` 均为 `edition = "2024", rust-version = "1.87"`。在 Rust 1.80 工具链上按声明版本将无法编译；CI 和本地均使用浮动 `stable`，所以未暴露。
- 影响：构建契约错误；离线/固定 1.80 CI 或下游按 `rust-version` 选工具链时会失败。非安全漏洞，但会影响可复现构建。
- 修复：将工作区与各 crate 的 `rust-version` 提升到 `1.87`（或明确固定工具链版本，如 `1.87.x`，并同步 CI 的 `rustup toolchain install` 与 `rust-toolchain.toml`）；在 D10 中补记 MSRV 变更。

### NB-5（Medium）缺少 response ↔ request 绑定校验函数；`validate_response_shape` 不绑定 `requestId` / `kind` / `signerAddress`

- 位置：`crates/wallet-protocol/src/validate.rs:455-520`（`validate_response_shape`）、`crates/wallet-protocol/src/crypto.rs:240-245`（`verify_sig_b`）；文档依据 `signer/docs/signer-implementation.md §6.4`（“signerAddress 必须与签名端按 walletId + account 推导的地址一致；展示端也要验证”）、`signer/docs/protocol.md §6`
- 证据：crate 只提供 shape 校验和 `sigB` 验签，不提供“给定 request/派生地址，校验 response”的函数。若 Phone A 直接调用这两个函数就接收响应，则：攻击者/C 端可以把同一 Phone B 对另一 `requestId`、另一 `kind` 或另一账户的合法签名响应重放到当前请求；`kind=typedData` 的 `signature` 与 `kind=transaction` 的 `signedTx` 也可能与请求 kind 不匹配。文档要求展示端检查，但代码没有强制或示例路径。
- 影响：当前增量没有 Phone A 实现，故不阻断；但这是下一增量接入时最容易漏掉的绑定，属于 API 设计缺口。
- 修复：新增并测试 `validate_response_for_request(request, response, derived_address)`：校验 `v`、`request_id == request.request_id`、`result.kind == request.kind`、`signerAddress` 与派生地址一致（大小写不敏感）、signed 时无拒绝字段 / rejected 时无 result（复用现有逻辑）；在文档/验证清单中列为 Phone A 必须调用项。

### NB-6（Low）`yubikeyAttestation` 仅校验非空，未校验摘要/签名

- 位置：`crates/wallet-protocol/src/validate.rs:511-518`；文档依据 `signer/docs/signer-implementation.md §6.4`（摘要应为 `SHA-256("kp-tx-auth-v1" || chainId || txHash || requestId)` 的 PIV 9C P-256 签名）
- 证据：实现只检查 `type == "piv-9c-p256"` 且 `digest`/`signature` 非空；不提供摘要计算/验证辅助函数，也不检查摘要与响应字段的一致性。schema 同样只约束类型/非空。
- 影响：attestation 目前只是“可携带”字段，任何非空值都通过 shape 校验；若下一增量把它当审计凭证使用，必须在独立逻辑中重算并验签（PIV 9C 公钥/证书链）。
- 修复：在硬件/下一增量实现时补 `verify_yubikey_attestation(response, chain_id, piv_pubkey)` 并重算摘要；在此之前在文档注明仅透传。

### NB-7（Low）`validate_request` 的账户派生绑定为可选参数，默认跳过

- 位置：`crates/wallet-protocol/src/validate.rs:377-381,434-436`；`docs/decisions/phase-0-freeze.md` D9
- 证据：`ValidationParams.derived_address: Option<[u8; 20]>`，为 `None` 时跳过 `check_account_binding`；默认构造函数 `ValidationParams::new` 即为 `None`。D9 已明确下一增量由 BIP32 派生层强制绑定 `index`/`path`/`address`。
- 影响：与 D9 一致，当前仅为钩子；但如果下一增量仍保留 `None` 默认路径，调用方遗漏时会出现“未核对地址仍可进入签名阶段”的绕过。
- 修复：BIP32 落地时将 `derived_address` 改为必填（或单独提供无跳过分支的 `validate_request_derived`），并在 `None` 时在 release API 返回 `ACCOUNT_MISMATCH`/`INTERNAL_ERROR`，仅保留显式测试构造入口。

### NB-8（Low）Argon2id 参数上限允许未认证前的 1 GiB / 高迭代开销

- 位置：`crates/wallet-core/src/kdf.rs:28-38,79-97`；`crates/wallet-core/src/envelope.rs:359-364,793-806`
- 证据：D5 冻结的上限为 `m ≤ 1_048_576 KiB (1 GiB)`、`t ≤ 64`、`p ≤ 16`。`Envelope::derive_kek` 在 AEAD 认证（AAD/标签校验）之前就按信封中的参数执行 `Argon2id`：被篡改/损坏/同步覆盖的信封（`m=1048576,t=64`）会在每次解锁尝试消耗 1 GiB 内存与大量 CPU，移动端可能 OOM/卡死。文档 §3.1 建议实际使用 64–256 MiB。
- 影响：本地信封文件完整性被破坏或恶意替换时的资源耗尽（本地 DoS；不会导致密钥泄露），且信封本身未经认证前无法识别参数被改。
- 修复：把 `MAX_ARGON2_M_KIB` 降到设备可承受范围（如 262144 KiB）或按设备能力设上限并在 UI 层提示；或先以独立方式校验信封头完整性（如本地 MAC）再跑 Argon2。

### NB-9（Low）信封原子写入缺少父目录 fsync；临时文件权限依赖 umask

- 位置：`crates/wallet-core/src/envelope.rs:892-926`；文档依据 `signer/docs/signer-implementation.md §4.5`（临时文件 + `fsync` + `rename`）
- 证据：写临时文件后 `file.sync_all()` 并 `rename`，但未对父目录 `fsync`，掉电时 rename 可能未持久化；`OpenOptions::new().write(true).create_new(true)` 未设 `mode(0o600)`，默认权限由 umask 决定。旧文件替换后权限也可能变成新文件默认值。
- 影响：崩溃一致性弱于文档承诺；同机其他用户可读加密信封元数据（密文本身受 KEK 保护，风险低）。
- 修复：rename 后 `File::open(parent)?.sync_all()`；Unix 下用 `OpenOptionsExt::mode(0o600)` 创建临时文件（并保留已有文件的权限策略）。

### NB-10（Low）秘密/测试辅助 API 暴露面小问题

- 位置：`crates/wallet-core/src/seed.rs:90-114`；`crates/wallet-protocol/src/crypto.rs:33-36,162-184`；`docs/decisions/phase-0-freeze.md` D3
- 证据：
  - `SeedPayload::encode()` 返回普通 `Vec<u8>`（含明文 seed），`encode_zeroizing()` 才是零化版本；生产路径已用 `encode_zeroizing`，但公开 API 容易被误用。
  - `signing_key_from_seed` 被公开导出且 `lib.rs` 重新导出，D3 明确“仅为测试确定性辅助函数，不得用于生产密钥生成”；同时 `crypto.rs:35` 注释写“counter is a single byte”，实际 `crypto.rs:173` 写入 `counter.to_be_bytes()`（u16 BE）。
- 影响：低（需调用方误用）；注释与实现不一致。
- 修复：`encode()` 改为 `pub(crate)` 或返回 `Zeroizing<Vec<u8>>`；`signing_key_from_seed` 重命名/加 `test-keys` feature 并修正注释。

### NB-11（Low）CI 供应链加固项：Action 按 tag 而非 commit SHA 固定；工具链浮动

- 位置：`.github/workflows/ci.yml:34,51,61,71,80,90,93,105,120,132,152,185,194,207`；`rust-toolchain.toml:4`
- 证据：`actions/checkout@v4`、`Swatinem/rust-cache@v2`、`actions/setup-python@v5`、`EmbarkStudios/cargo-deny-action@v2`、`actions/upload-artifact@v4` 均为可移动 tag；`ci.yml` 各 job 执行 `rustup toolchain install stable` 且 `rust-toolchain.toml` 为 `stable`。supply-chain 日志出现 `Node.js 20 is deprecated ... actions/checkout@v4` 警告。
- 影响：tag 可被上游重写；浮动 `stable` 使工具链/依赖解析不可复现（与 NB-4 相关）。现有 `permissions: contents: read`、无 `pull_request_target`、无 secrets、Dependabot 已配置，权限面已最小化。
- 修复：将 Action 固定到完整 commit SHA（Dependabot 会继续更新）；固定 Rust 版本（如 `1.87.x`）并让 CI 与 `rust-toolchain.toml` 使用同一版本；升级到 checkout@v5 等消除 Node20 警告。

### NB-12（Low / Info）协议可选字段在直接 JSON serde 路径接受 `null`（线格式已被 canonical 检查拒绝）

- 位置：`crates/wallet-protocol/src/types.rs:198-207,222-231,241-246,266-274` 等（普通 `Option<T>`，未用 `deserialize_optional_strict`）
- 证据：`source.name: null`、`reasonCode: null`、`result: null` 等在直接 `serde_json::from_value::<SignRequest/SignResponse>` 时会反序列化为 `None`，而 schema 对应字段类型不允许 `null`（仅 request 的 `tx/typedData/message/viewerSummary` 与 `response` 未显式允许 null 的字段不同）。CBOR 线上：显式 null 会被解码为 `None`，重新编码省略该字段导致 `NonCanonical` 拒绝（已有测试覆盖）。
- 影响：线格式安全；仅 JSON 文档/测试向量路径宽容，可能掩盖向量构造错误。
- 修复：对 schema 不允许 null 的 Option 字段统一使用 `wallet-core` 同款 `deserialize_optional_strict`，或在文档明确 JSON 形式为规范化输入。

### NB-13（Info）`validate_request` 在 sigA 之后、后续校验失败前即写入 ReplayCache

- 位置：`crates/wallet-protocol/src/validate.rs:424-438`
- 证据：顺序为 `check_not_used → check_expiry → record → wallet_known → account_binding → chain → payload/source`。因此一个 sigA 有效但 `chainId`/`payload` 非法的请求会占用 `requestId`，重试返回 `REQUEST_REPLAY` 而非原错误。
- 影响：与 D7“仅在 sigA 验签通过后插入；过期/非法生命周期请求不占用缓存”一致（过期在 record 之前检查），且请求确由已配对 Phone A 签名，不构成可利用 DoS；仅记录行为以便文档明确。

---

## 3. 文档一致性矩阵（Conformance Matrix）

| 文档要求 | 实现 / 测试 | 状态 |
|---|---|---|
| RFC 8949 core deterministic CBOR：最短编码、定长、无 tag/float/不定长/重复 key/尾随、深度 ≤32、单项 ≤64 KiB | `wallet-cbor/src/lib.rs`；单测 23 项（整数/负整数边界、UTF-8、重复/乱序 key、非最短、截断、深度、尺寸边界） | ⚠️ 通过；key 排序为 §4.2.3 length-first（NB-2；text-key 场景等价） |
| 请求 64 KiB / 响应 128 KiB / watch-only 64 KiB | `lib.rs:61-65`、`wire.rs`；`size_limits_and_trailing_bytes`、`size-limits.json` | ⚠️ 请求/watch-only 一致；响应有效上限 64 KiB（NB-1） |
| 未知字段拒绝（含嵌套对象） | `deny_unknown_fields` 全覆盖；`cbor_unknown_and_noncanonical_objects_are_rejected`、`serde_unknown_fields_are_rejected`、`unknown-field-*.json` | ✅ |
| 信封 v1 schema 严格性（additionalProperties=false、未知版本/模式/算法拒绝） | `envelope.rs` 各结构 `deny_unknown_fields` + 枚举；`json_rejects_unknown_fields_unknown_enums_and_wrong_types` 等 | ✅ |
| mode ↔ HKDF info 绑定；因子与 mode 严格互斥（D5） | `kdf.rs:241-247`、`envelope.rs:359-395`；`factor_validation_enforces_method_and_mode_rules`、`validation_rejects_semantic_mismatches_and_bad_fields` | ✅ |
| 信封 v1 salt 恰好 16B；Argon2id 边界 m 8192..=1048576、t 1..=64、p 1..=16 | `kdf.rs:28-38,86-97`、`envelope.rs:315-365`；`argon2id_param_bounds_are_enforced` 等 | ✅（上限资源问题见 NB-8） |
| Argon2id 默认 m=131072 KiB, t=3, p=1, L=32 | `kdf.rs:19-25,262-281`；默认参数 KAT `argon2id_default_params_known_vector` | ✅ |
| HKDF-SHA256 IKM 顺序与 info：`k_tee\|\|k_pin`/a、`k_hw\|\|k_pin`/b、`k_tee\|\|k_hw\|\|k_pin`/ab，salt=`salt_kek` | `kdf.rs:304-370`；`kek_derivation_known_vectors_and_ikm_order`、`kdf_vectors_match`、RFC5869 用例 | ✅ |
| AAD = CBOR({v,walletId,mode,kdf,factors,meta,aead:{alg,nonce}})，可选项缺席时省略，与 JSON key 顺序无关，不含 ciphertext/tag | `envelope.rs:604-697`；`aad_matches_known_vector`（554B 固定十六进制）、`aad_is_independent_of_json_key_order` | ✅ |
| 篡改任意 AAD 头字段 → 解密失败；无算法回退 | `envelope.rs:757-781`；`envelope_header_tamper_fails_authentication`（20+ 字段 + mode 交叉切换） | ✅ |
| AES-256-GCM nonce 12B/tag 16B；XChaCha20-Poly1305 nonce 24B/tag 16B；随机 nonce | `aead.rs`；GCM/XChaCha KAT、篡改、nonce 长度、随机唯一性测试；`aead_vectors_match` | ✅ |
| SeedPayload 布局 `[v=1][seed_len u16 BE][seed][flag][pass_len u16 BE][pass]`，seed 16..=64、pass ≤64、flag 一致性、尾随拒绝 | `seed.rs:1-176`；8 项边界/篡改/往返/脱敏测试 | ✅ |
| 秘密 Debug 脱敏、错误不含 seed/PIN/KEK、drop zeroize、无 unsafe | `seed.rs`（ZeroizeOnDrop + 脱敏 Debug）、`kdf.rs`/`aead.rs`（Zeroizing）、`error.rs` 固定文案、三 crate `#![forbid(unsafe_code)]`；`seed_payload_debug_redacts_secrets`、`envelope_wrong_pin_and_wrong_factor_fail_closed` | ✅（`SeedPayload::encode` 非零化公开 API 见 NB-10） |
| sigA/sigB 域分离 + 预哈希（不二次 SHA-256） | `crypto.rs:120-154,210-245`（`sign_prehash`/`verify_prehash`）；`prehash_digest_matches_domain_cbor_formula`、`keys-and-digests.json` KAT | ✅ |
| sig 格式 `p256:<base64url no-pad>` 64B `r\|\|s`，强制 low-S；高-S/错前缀/错长度/尾随拒绝；公钥 33B 压缩、兼容 65B 解码 | `crypto.rs:50-118,188-206`；`signature_encoding_rejections`、request/response `high_s_*`、`wrong_prefix_*`、`padded_base64_sig_b`、`verifying_key_text_roundtrip_and_rejections`；已核对 `P256_N`/`P256_HALF_N` 与真实群阶一致 | ✅ |
| sigA/sigB 覆盖除自身外全部字段 | 摘要对 `serde_json::to_value` 全字段后移除 `sigA/sigB` 再 CBOR；`tampered_*_after_signing` 向量覆盖链 ID、tx.to、tx_hash、requestId、attestation | ✅ |
| watch-only sigB 使用响应域（D2） | `crypto.rs:29-30,149-154`；`watch-only.json` KAT、`watch_only_tamper_vector` | ✅（D2 保守决议；类型结构互斥，无误用路径） |
| 17 个 reasonCode 完整建模、大小写一致 | `error.rs:95-160`；`all_seventeen_reason_codes_roundtrip` | ✅ |
| 校验顺序 protocol.md §6：结构 → sigA → replay/时钟 → wallet/派生地址 → chain → kind/source → 载荷解码 → viewerSummary | `validate.rs:416-440`；27 条 `request-cases.json` 向量 + `validation_gate_order_and_mapping` | ⚠️ §6.1–6.6 已实现（派生地址为可选钩子，D9；§6.7–6.8 交易解码/viewerSummary 实对照按 D9 留给下一增量） |
| 有效期 (0,300] 秒、默认时钟偏差 30 秒、溢出安全 | `validate.rs:111-119,229-243`；`expiry_and_clock_skew_boundaries`、`expired_request`、`future_created_at_beyond_skew`、`validity_window_too_long`；全程 `saturating_add` | ✅ |
| ReplayCache：单次使用、默认 300+30+60=390s、有界、满则 fail closed、过期不占用 | `validate.rs:277-362`；`replay_cache_single_use_ttl_and_capacity`、`replay_second_use` | ✅（NB-13 记录语义） |
| dApp：origin+method 必填、method 允许列表且与 kind 匹配、`eth_sign` → UNSUPPORTED_METHOD | `validate.rs:171-204`；向量 `dapp_missing_origin/method`、`dapp_eth_sign_rejected`、`dapp_method_kind_mismatch` | ✅ |
| `tx.from` 存在时必须等于 `account.address`（大小写不敏感） | `validate.rs:135-142`；`account_mismatch_tx_from`、`structure_rules_for_payloads_and_sources` | ✅ |
| `account.address` 与派生地址绑定（下一增量接入） | `validate.rs:257-267,434-436`；`chain_and_account_binding` | ⚠️ 钩子存在；`derived_address=None` 跳过（D9/NB-7） |
| viewerSummary 仅交叉比对，不作签名依据 | `types.rs:131-163`、`validate.rs:556-567`；`viewer_summary_hook`、`viewer_summary_mismatch/match` | ✅（钩子；真实解码对照下一增量） |
| 响应语义严格：signed 无 reason；rejected 无 result；tx 结果仅 signedTx/txHash；message/typedData 仅 signature；拒绝响应同样带 sigB 并验签 | `validate.rs:455-520`、`crypto.rs:249-268`；`response_shape_semantics`、8 条 `response-cases.json`、`build_rejected_response` | ✅（缺 request 绑定 NB-5；attestation 仅透传 NB-6） |
| watch-only shape：v、walletId、≥1 账户、chain 非空/非 0/不重复 | `validate.rs:525-549`；`watch_only_shape_rules` | ✅（index/path 对应 D9 延后） |
| 信封/回复 fail-closed、未知版本拒绝、无静默降级 | `envelope.rs` 全路径先 `validate`；`unknown_version_is_rejected_everywhere` 等 | ✅ |
| 安全红线：无 seed 恢复入口、无未校验 signedTx 广播、无遥测/远程配置/运行时下载、依赖锁文件、负向测试覆盖 | 代码检索无网络/进程/遥测调用；`Cargo.lock` 已提交；负向向量/测试齐全 | ✅（本增量范围） |
| CI：`permissions: contents: read`、无 `pull_request_target`、无 secrets、fmt/clippy/test/schema/supply-chain/lockfile/sbom | `.github/workflows/ci.yml`、`deny.toml`、`scripts/ci/validate_schemas.py`；运行 `50098976945` 全绿、`sbom` PR 阶段 skip（符合验证文档 §2） | ✅（Action 固定/工具链见 NB-11；MSRV NB-4） |
| 依赖 advisory：`cargo deny check advisories bans licenses sources` 无未处理 advisory | `deny.toml` `ignore=[]`；`61dbc5d` supply-chain 日志 `advisories ok, bans ok, licenses ok, sources ok` | ✅（`3803abc` 曾因 RUSTSEC-2026-0387 失败，已修复） |

### 披露决议 D1–D10 一致性

| 决议 | 代码一致性 | 备注 |
|---|---|---|
| D1 预哈希 + low-S + 严格签名文本 | ✅ | `sign_prehash`/`verify_prehash`；P-256 群阶常量精确 |
| D2 watch-only 使用响应域 | ✅ | 与 D2 一致；两类对象字段集互斥且均可严格解码 |
| D3 公钥编码与测试密钥辅助 | ⚠️ | 编解码一致；`signing_key_from_seed` 公开导出与“不得用于生产”措辞存在误用面，`counter` 注释为“single byte”而实现为 u16（NB-10） |
| D4 信封 AAD 结构 | ✅ | `aead` 嵌套、None 省略、`wrappedKtee:null` 规范化、与 JSON 顺序无关 |
| D5 无 `tee` 的 `yubikey+pin`、salt 16B、Argon2 边界 | ✅ | 实现拒绝 §4.1 冲突示例（按 schema）；上限资源问题见 NB-8 |
| D6 结构校验（偏严）与响应语义 | ✅ | 全部落实；`account.index`↔`path` 与真实解码按 D9 延后 |
| D7 ReplayCache | ✅ | 390s、容量满 fail closed、过期不占用；NB-13 记录 post-sigA 失败也占用 |
| D8 CBOR 解码严格性 | ⚠️ | 严格性落实；排序表述与 RFC 8949 §4.2.1 不符（NB-2）；响应上限（NB-1） |
| D9 下一增量绑定 | ✅ | 已明确 `account.index`/`path`/`address` 绑定与交易解码/viewerSummary 实对照义务 |
| D10 p256 0.14 安全修订 | ✅ | RUSTSEC-2026-0387 解除，KAT 与确定性签名不变；MSRV 声明需同步（NB-4） |

---

## 4. 测试与 CI 证据

### 4.1 独立运行（审查者在 `/tmp` 对 `61dbc5d` 干净快照执行；`CARGO_TARGET_DIR` 隔离，未改动共享工作树）

```
cargo test --workspace --all-targets
  wallet-cbor   unit:     23 passed; 0 failed
  wallet-core   unit:     44 passed; 0 failed
  wallet-core   vectors:   3 passed; 0 failed
  wallet-protocol unit:   23 passed; 0 failed
  wallet-protocol vectors: 6 passed; 0 failed
  TOTAL: 99 passed; 0 failed

cargo clippy --workspace --all-targets --all-features -- -D warnings   -> exit 0
cargo fmt --all -- --check                                             -> exit 0
```

补充说明：审查期间曾在 `3803abc` 工作树上观察到另一任务正在进行的 `p256 0.14` 编辑；随后以 `61dbc5d` 干净快照重跑，以上结果为该提交结果。

### 4.2 针对抗性探针（在 `/tmp` 副本新增临时测试，未进入仓库）

1. 响应大小（NB-1）：`signedTx`≈70 KB 的 `SignResponse`，`MAX_RESPONSE_CBOR=131072`，
   `sign=Err(Cbor("text string length exceeds 65536 bytes"))`，`to_cbor` 同错。
2. CBOR key 顺序（NB-2）：`{false: 1, 24: 2}` → `a2f401181802`（length-first）；RFC 8949 §4.2.1 bytewise 应为 `a2181802f401`。
3. 分配放大（NB-3）：33 层 `0x99` 数组头（各声明 65000 项）+ null 填至 65,536 B → `Err("nesting depth exceeds limit of 32")`；进程 `VmPeak` 增量 `64,016 KiB`。
4. 解析辅助函数复核：`P256_N`、`P256_HALF_N` 与 P-256 群阶/半阶精确相等（Python 比对 diff=0）；`ecdsa 0.17.1` 的 `SigningKey` 实现 `Drop + ZeroizeOnDrop`（`zeroize`），`Signature::from_slice` 校验 r/s 标量范围。

### 4.3 PR #2 CI 状态

| 检查 | `3803abc`（运行 `50098101531`） | `61dbc5d`（运行 `50098976945`，当前 HEAD） |
|---|---|---|
| fmt | pass | pass |
| clippy | pass | pass |
| test | pass | pass |
| schema | pass | pass |
| lockfile | pass | pass |
| supply-chain | **fail**（RUSTSEC-2026-0387，`crypto-bigint 0.5.5`） | **pass**（`advisories ok, bans ok, licenses ok, sources ok`） |
| sbom | skipping（PR 阶段按设计跳过） | skipping |

- PR 可合并状态：`MERGEABLE`（`gh pr view 2`）。
- 运行日志附带 `Node.js 20 is deprecated ... actions/checkout@v4` 警告（非阻断，见 NB-11）。

---

## 5. 明确未验证项（NOT Verified）

1. **硬件与真机**：Android StrongBox/TEE Keystore、iOS Secure Enclave（P-256 ECDH / Keychain）、YubiKey 5 NFC（FIDO2 hmac-secret、PIV 9D RSA-OAEP 解密 shard、PIV 9C attestation 验签与证书链）、NFC/APDU 分片、认证提示与安全输入 UI。
2. **密码学下一增量**：BIP39 助记词、BIP32 派生、secp256k1 私钥与 EIP-155/EIP-1559 签名哈希、RFC6979 对 secp256k1 的实现、EIP-712 typed data 解析、ERC-20 selector/盲签策略、真实 `viewerSummary` 与解码交易的对照、`account.index`↔`path`↔`address` 派生绑定（D9）。
3. **端到端链路与传输**：QR/UR 多帧、BLE（Noise 框架、分片/重组上限）、NFC 手机间传输、同机 Local Transport（IPC/App Group/权限）、配对指纹（SHA-256→Base32 ≥8 位）生成与人工核对界面。
4. **平台与环境**：Android/iOS 真实构建、Keystore attestation、卸载/恢复/备份行为、性能与 Argon2id 在目标机型上的耗时；Desktop/CI Linux 之外未验证。
5. **形式化与差分验证**：未做 Argon2id/AES-GCM/XChaCha20-Poly1305/P-256 的独立形式化或常数时间分析（依赖上游 crate 与 Cargo.lock 版本）；未与第二套独立 CBOR/ECDSA 实现做差分模糊测试（仅使用仓库 KAT 向量与上述探针）；未做长时间 fuzz。
6. **供应链时间性**：未由审查者本地重跑 `cargo-deny`（依据 `61dbc5d` CI `supply-chain` 日志；advisory DB 随时间更新）；`sbom` CycloneDX 产物未在 PR 阶段生成/审查。
7. **人工核验清单**：`docs/verification/phase-0-increment-1.md` 中人工逐项勾选与“人工核验结论”尚未填写，属合并前人工门禁，不在本次代码复核范围内（本报告 §3/§4 提供可填写的证据）。

---

## 6. 复核声明

- 本次为只读代码复核；审查者仅新建/写入 `docs/reviews/phase-0-increment-1.md`，未修改任何代码、测试、CI、`Cargo.lock` 或其它文档，未 commit/push。
- 审查基线以 `61dbc5d`（含 `p256 0.14` 修订）为准；`3803abc` 的 RUSTSEC-2026-0387 阻断项已确认在 `61dbc5d` 解除。

---

## 7. 增量复核 Addendum — commit `525397c`（2026-12-18）

- 复核范围：仅 `git diff 61dbc5d 525397c` 的变更文件（wallet-cbor、wallet-protocol、三个 Cargo.toml、D8/D11、验证文档、新增测试）；只读，未修改代码/测试/CI，未 commit/push。
- 复核提交：`525397c`（`fix(protocol,cbor): address review NB-1/NB-2/NB-3/NB-4/NB-5`）；`p256 0.14.0 / ecdsa 0.17.1 / elliptic-curve 0.14.3 / crypto-bigint 0.7.12` 仍为受审版本。
- **增量结论：APPROVE WITH COMMENTS** — NB-1～NB-5 的代码修复均正确，未发现新增代码缺陷；残留 1 处文档不一致（验证清单第 55 行仍写旧排序规则）与 2 处低风险 API 注意事项（见 D-1、D-2）。
- 原报告 NB-6～NB-13（硬件 attestation 实校验、derived_address 可选、Argon2 上限、信封 fsync/权限、encode 零化、Action SHA 固定、JSON null 宽松、replay 占用语义）不在本次 delta 范围，状态不变（仍为非阻断）。

### 7.1 NB-1～NB-5 修复验证

| 项 | 修复位置（`525397c`） | 复核证据 | 状态 |
|---|---|---|---|
| NB-1 响应 128 KiB 上限 | `crates/wallet-cbor/src/lib.rs:13`（`MAX_ITEM_BYTES = 131_072`）；边界测试 `lib.rs:773,793`；`crates/wallet-protocol/src/tests.rs:1363` | 独立探针：构造 `signedTx` 长度 n=130,872 的 `SignResponse`，`to_cbor().len() == 131072`，`from_cbor` 往返字节一致；n+1 → `Cbor("encoded item exceeds 131072 bytes")` 拒绝。请求 70,000 字节 message → `TooLarge { max: 65536, actual: 70301 }`；约 64 KiB 请求正常编码（64,299 B）。`response_supports_128kib_wire_limit` 覆盖 80 KiB 往返与 >128 KiB 拒绝。 | ✅ 已修复 |
| NB-2 RFC 8949 §4.2.1 字节序 | `crates/wallet-cbor/src/lib.rs:66-69`（`a.cmp(b)`）；混合 key 向量 `lib.rs:438-444`；D8/D11 更新 | 探针：`{false:1, 24:2}` → `a2 1818 02 f4 01`（旧 length-first `a2 f4 01 1818 02` 被 decode 拒绝）；text-key map 顺序与旧向量一致（AAD/协议 KAT 101 项全过）。 | ✅ 代码已修复；⚠️ 验证文档残留旧文案（D-1） |
| NB-3 预分配放大 | `crates/wallet-cbor/src/lib.rs:330,343`（`with_capacity(count.min(256))`） | 探针：33 层 `0x99` 数组头（各声明 65000 项）+ null 填至 65,536 B → 仍以 `nesting depth exceeds limit of 32` 失败，`VmPeak` 增量 **0 kB**（修复前 +64,016 kB）。大数组仍按 `count` 完整解析，仅容量按需增长。 | ✅ 已修复 |
| NB-4 MSRV | `Cargo.toml:11`、`crates/wallet-cbor/Cargo.toml:5`、`crates/wallet-protocol/Cargo.toml:5` 均为 `rust-version = "1.87"`（wallet-core 继承 workspace） | 与 `p256 0.14.0`（1.85）及 `ecdsa 0.17.1 / elliptic-curve 0.14.3 / crypto-bigint 0.7.12`（1.87）一致。`rust-toolchain.toml` 仍为 `stable` 浮动（NB-11 未关闭，非本次宣称范围）。 | ✅ 已修复 |
| NB-5 response↔request 绑定 | `crates/wallet-protocol/src/validate.rs:530-562`；导出 `lib.rs:52`；测试 `tests.rs:1314,1363` | 函数顺序：`validate_response_shape` → `response.request_id == request.request_id` → signed 时 `result.kind == request.kind` → `derived_address` 为 Some 时 `signerAddress` 等于派生地址。测试覆盖错误 requestId（signed/rejected）、错误 kind、错误派生地址，并单独 `verify_sig_b`。 | ✅ 已修复；⚠️ 见 D-2 |

### 7.2 残留 / 新发现（均非阻断）

#### D-1（Low，文档）验证清单仍写 length-first 排序

- 位置：`docs/verification/phase-0-increment-1.md:55`
- 证据：仍为“map key 按「编码长度→字节序」排序”，与 `docs/decisions/phase-0-freeze.md:52`（D8，已改为 RFC 8949 §4.2.1 字节序）、D11、`wallet-cbor` 实现及新增混合 key 向量矛盾。
- 影响：人工核验清单会把正确的 bytewise 实现误判为不符；无运行时影响。
- 修复：改为“map key 按 RFC 8949 §4.2.1 确定性编码字节序排序（text-key 场景与 length-first 等价）”。

#### D-2（Low，API 注意）`validate_response_for_request` 的 `derived_address: Option` 传 `None` 时跳过 `signerAddress` 绑定

- 位置：`crates/wallet-protocol/src/validate.rs:530-562`（函数文档已注明 “when `derived_address` is supplied”）
- 证据：独立探针：请求 `account.address=0x1111…`，响应 `signerAddress=0x2222…`，`derived_address=None` 时返回 `Ok`，`Some(derived)` 时返回 `Err(Invalid("signerAddress does not match the account address"))`。函数不调用 `verify_sig_b`（文档明确要求调用方另验）。
- 影响：Phone A 若传 `None` 会失去 signerAddress 绑定；但 `requestId` 与 `kind` 仍被校验。不构成当前增量缺陷（当前无 Phone A 实现）。
- 修复：Phone A 调用约定必须传 `Some(derived)`；可考虑在 `None` 时回退比较 `request.account.address`（该字段受 sigA 覆盖且下一增量将绑定派生地址），或提供无 `Option` 的生产入口；补 `None` 分支测试。

#### D-3（Info，测试覆盖）128 KiB 超限路径与 `derived=None` 分支未显式覆盖

- 位置：`crates/wallet-protocol/src/tests.rs:1393-1416`
- 证据：>128 KiB 用例使用单个约 140 KB `signedTx` 字符串，命中 `wallet-cbor` 的单字符串/单项 128 KiB 上限（`Cbor` 错误），未覆盖“总长 >128 KiB 但单项 ≤128 KiB”时由 `encode_struct` 的总长检查返回 `TooLarge` 的路径；`derived_address=None` 分支无测试。两条路径均已由本次探针/代码检查确认行为正确（>128 KiB 拒绝；None 跳过 signer 绑定）。
- 修复（可选）：补一条总长 128 KiB+1 的多字段响应 `TooLarge` 用例与 `None` 行为用例。

### 7.3 增量测试与 CI 证据

- 独立运行（`/tmp` 上 `525397c` 干净快照，隔离 `CARGO_TARGET_DIR`）：
  - `cargo test --workspace --all-targets`：**101 passed / 0 failed**（wallet-cbor 23；wallet-core 44 + 3；wallet-protocol 25 + 6），与 `docs/verification/phase-0-increment-1.md:28` 的基线一致。
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`：exit 0。
  - `cargo fmt --all -- --check`：exit 0。
- PR #2 CI（运行 `50100986348`，`525397c`）：`fmt / clippy / test / schema / lockfile / supply-chain` 全部 **pass**，`sbom` PR 阶段 skip（符合设计）。`3803abc` 的 RUSTSEC-2026-0387 与 `61dbc5d` 的修复结论保持有效。
- 未新增验证范围：硬件（TEE/Secure Enclave/YubiKey）、BIP32/交易解码/EIP-712/viewerSummary 实对照、QR/BLE/NFC、移动端实机构建、形式化常数时间分析仍与 §5 相同未验证；本次未对 diff 之外的代码重新做全量审查。
