# Phase 0 · Increment 2 — 独立安全复核（PR #9）

- 复核对象：`feat/phase0-increment-2` → `main`，PR #9
- 复核提交：`a959c82`（`a959c8227e951979778ab547b3dc5a9399583d58`，PR HEAD）
- 复核人：security-reviewer-2（独立复核，只读；未修改代码、测试、CI 或其它文档；未 commit/push）
- 复核日期：2026-12-18
- 结论：**APPROVE WITH COMMENTS**

## 0. 结论摘要

- 未发现阻断性问题（Blocking）。BIP39/BIP32 派生、EVM 地址、RLP、EIP-155 / EIP-1559 签名与恢复的密码学行为经官方向量 + 独立 Python（纯 big-int secp256k1 / 自实现 Keccak-256 / RFC6979）交叉复核一致；`a959c82` 上 CI 全部 required checks 通过，本地 `cargo test --workspace --all-targets` **134 passed / 0 failed**，`clippy -D warnings`、`fmt --check`、`cargo-deny` 均通过。
- 核心正确性复核要点：
  - EIP-155 官方向量（key `4646...46`）：摘要 `daf5a779...4c8e53`、`r=28ef6134...636276`、`s=67cbe9d8...6a3b6d83`、`v=37`、raw 与 txHash `33469b22...0788` 全部逐字节匹配；签名者恢复为 `0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F`。
  - EIP-1559 固定向量（tx.rs `eip1559_sign_and_recover`）：摘要 `cdce5587...2823284b`、r/s、yParity=1、`0x02 || rlp(...)` raw、txHash `e0b1d710...bf15cd` 与独立 Python 实现完全一致。
  - BIP32 官方 vector 1（master / `m/0'` / `m/0'/1`）、Hardhat 12 词 `m/44'/60'/0'/0/{0,1,2,7}` 地址（`0xf39Fd6...2266`、`0x709979...79c8`、`0x3C44Cd...93BC`、`0x14dC79...d9955`）独立复算一致。
  - 专门构造“归一化前 s 为高值”的向量（nonce=0，digest `7dbc5644...bb32e`）：Rust 输出与独立 Python 的 low-S 归一化结果逐字节一致（yParity=1、s=`3cef06a6...e41cb`），证明 k256 0.14 在 low-S 归一化时正确翻转 recovery parity；高-S 孪生签名（两种 parity）均被 `recover_signer` 拒绝。
- 非阻断发现共 8 项（Medium 3 / Low 3 / Info 2），集中在秘密材料零化（助记词 `String` 未 `Zeroizing`、`bip39` 未启用 `zeroize` feature；BIP32 HMAC/IL/scalar/堆缓冲临时量未清零）、12 词 `mnemonic_to_seed` helper 暴露面、以及测试/API 健壮性细节。均不影响本增量密码学正确性与合并门禁；建议在签名端生产路径接入前完成 NB-1 / NB-2 / NB-3。

---

## 1. 阻断发现（Blocking）

### 无

- 密码学实现、RLP 编码、EIP-155/1559 字段顺序与类型前缀、txHash、恢复、low-S 强制、高-S 拒绝、路径解析、RLP 边界、EIP-55 解析均通过代码审阅 + 独立复算。
- CI required checks 全绿；`cargo-deny` 无 advisory，依赖树与 D16 记录一致；`Cargo.lock` version 3→4（Cargo 1.87+，`rust-version.workspace = "1.87"`）与 `lockfile` job 一致。
- 工作区无其它 crate 被本增量修改（仅 `Cargo.toml` 增加 workspace member、`Cargo.lock`、`crates/wallet-chain/*`、`docs/*`）。

---

## 2. 非阻断发现（Non-blocking）

### NB-1（Medium）助记词短语未使用 `Zeroizing`，且 `bip39` 的 `zeroize` feature 未启用 — 与 D12 不一致

- 位置：
  - `crates/wallet-chain/src/mnemonic.rs:46-51`（`generate_mnemonic() -> Result<String, ChainError>`，`mnemonic.to_string()`）
  - `crates/wallet-chain/src/mnemonic.rs:54-57`（`mnemonic_from_entropy() -> Result<String, ChainError>`）
  - `crates/wallet-chain/src/mnemonic.rs:77-81`（`let seed = mnemonic.to_seed(passphrase); Ok(Zeroizing::new(seed))`）
  - `crates/wallet-chain/Cargo.toml:11`（`bip39 = { version = "2", features = ["std"] }`）
  - 决议文本：`docs/decisions/phase-0-freeze.md:81`（“助记词/seed 用 `Zeroizing`，不写日志”）
- 证据：
  - 返回给调用方的助记词是普通 `String`，`drop` 时堆内存不保证清零；与同文件 `mnemonic_to_seed` 返回 `Zeroizing<[u8; 64]>` 不一致。
  - `bip39 2.2.2` 的 `Mnemonic` 结构为 `words: [u16; MAX_NB_WORDS]`，只有启用可选 feature `zeroize` 才派生 `Zeroize, ZeroizeOnDrop`（`bip39-2.2.2/src/lib.rs:178`）；当前 `features = ["std"]` 未启用该 feature，解析/生成产生的临时 `Mnemonic` 词索引在 drop 后仍留在栈/内存。
  - `Mnemonic::to_seed` 返回裸 `[u8; 64]`（`bip39-2.2.2/src/lib.rs:562`），`Zeroizing::new(seed)` 是拷贝构造，原局部 `seed` 栈槽未经 `zeroize`。
- 影响：助记词（钱包最高价值秘密）在堆/栈上存在未清零副本；属于纵深防御缺口与 D12 字面偏离，不构成本增量密码学错误（现有生产路径尚未接入）。
- 修复：
  1. `crates/wallet-chain/Cargo.toml`：`bip39 = { version = "2", features = ["std", "zeroize"] }`；
  2. `generate_mnemonic` / `mnemonic_from_entropy` 返回 `Zeroizing<String>`（或自定义 `SecretPhrase` 类型，实现 `Display`/`ZeroizeOnDrop`，避免实现 `Clone`/`Debug` 泄漏）；测试同步调整；
  3. `mnemonic_to_seed` 中对 `Mnemonic::to_seed` 的裸数组显式 `zeroize`，或封装为 `Zeroizing<[u8; 64]>` 后避免额外拷贝；`parse_bip39` 返回的 `Mnemonic` 在 `to_seed` 后尽快 drop（启用 zeroize feature 后自动清零）；
  4. 更新 `docs/decisions/phase-0-freeze.md` D12 / 验证清单对应表述。

### NB-2（Medium）BIP32 派生中的临时秘密材料（HMAC 输出、IL、scalar、硬化输入堆缓冲）未显式清零

- 位置：
  - `crates/wallet-chain/src/bip32.rs:44-51`（`hmac_sha512` 返回裸 `[u8; 64]`）
  - `crates/wallet-chain/src/bip32.rs:88-99`（`from_seed` 中 `i`、`il`）
  - `crates/wallet-chain/src/bip32.rs:110-130`（`derive_child` 中 `data: Vec<u8>` 含硬化派生的原始私钥字节；`i`、`il`、`child_chain_code`）
  - `crates/wallet-chain/src/bip32.rs:57-77`（`combine_child` 的 `il_scalar`、`parent_scalar`、`child_scalar`、`child_bytes`、`child` 临时拷贝）
- 证据：`data` 以普通 `Vec<u8>` 分配，函数返回时仅 `drop` 内存，不写零；`i` 与 `il` 为本地栈数组，未被 `zeroize` 或 `Zeroizing` 包裹；`ExtendedPrivateKey::Drop`（`ZeroizeOnDrop`）只覆盖结构体内的 `secret` / `chain_code`，不覆盖上述临时副本。`signer-implementation.md §3.5` 要求签完名后对 seed、BIP32 根节点、secp256k1 私钥、HKDF 输出执行显式清零；D13 仅显式要求 `ExtendedPrivateKey` 的 secret/chain_code。
- 影响：派生/签名后栈与堆可能残留私钥或 IL 派生秘密（编译优化可能消除部分栈残留，但不可依赖）；对内存转储/同机攻击属纵深防御缺口。不改变密钥派生正确性。
- 修复：
  - `data` 改为 `Zeroizing<Vec<u8>>`（或构造后 `data.zeroize()`）；
  - `hmac_sha512` 返回值/`i`/`il`/`child_bytes` 用 `Zeroizing` 包裹，或在复制后立即 `zeroize()`；
  - `combine_child` 内标量运算完成后对 `Scalar`/`FieldBytes` 临时量做显式 `zeroize`（若 k256/elliptic-curve 的 `Scalar` 未实现 `Zeroize`，至少清零序列化后的 `FieldBytes` 并减少拷贝）；
  - 补一条零化测试（仿照 `key_is_zeroized_on_drop`）并考虑将 `mnemonic_to_seed` 的 64 字节 seed 以 `&mut Zeroizing<[u8;64]>` 直接传入避免拷贝。

### NB-3（Medium）`mnemonic_to_seed`（12/15/18/21/24 词）公开可达，24 词策略仅靠文档约束，存在误用风险

- 位置：
  - `crates/wallet-chain/src/mnemonic.rs:37-43`（`parse_bip39` 接受所有 BIP39 词数）
  - `crates/wallet-chain/src/mnemonic.rs:77-81`（`pub fn mnemonic_to_seed`）
  - 决议文本：`docs/decisions/phase-0-freeze.md:80`（仅用于官方向量与测试；signer 生产路径不得调用）
- 证据：独立探针确认 `mnemonic_to_seed(12 词 "abandon ... about", "")` 返回 `Ok`，而同 12 词在 `validate_mnemonic` 与 `mnemonic_to_seed_24` 返回 `Err(InvalidMnemonic)`；该函数为 `pub` 且随 `wallet-chain` 公开导出，无 `cfg(test)` / feature 隔离，调用方仅凭名字无法区分哪一个是钱包生产入口。
- 影响：未来签名端若误调用 `mnemonic_to_seed`，会接受 12 词（128 bit 熵）助记词并派生地址，违背钱包 24 词（256 bit 熵）策略；当前本增量尚无签名端生产调用，不阻断。
- 修复：将向量/测试 helper 改名（如 `mnemonic_to_seed_for_vectors`）并 `#[cfg(any(test, feature = "test-vectors"))]` 门控，或降为 `pub(crate)` + `#[cfg(test)]` 重导出；生产公开 API 只保留 `validate_mnemonic` + `mnemonic_to_seed_24`（内部可复用私有解析函数避免二次解析）。

### NB-4（Low）`address_from_uncompressed` 不校验曲线点合法性

- 位置：`crates/wallet-chain/src/address.rs:22-30`；测试 `crates/wallet-chain/src/address.rs:143-146`
- 证据：函数仅校验长度 65 与首字节 `0x04`，随后直接对 `pubkey[1..]` 做 Keccak-256；现有测试甚至用 `[0x04, 0..., 0x01]`（x=0,y=1，不在 secp256k1 曲线上）断言 `is_ok()`。压缩路径 `address_from_compressed` 通过 `k256::PublicKey::from_sec1_bytes` 做了点校验。
- 影响：作为公开 API 会为非法点字节返回确定地址；签名/恢复内部路径传入的是 k256 生成或恢复出的合法点，故不影响 EIP-155/1559 正确性。若外部调用方把未验证公钥字节传入会得到“伪地址”。
- 修复：在 `address_from_uncompressed` 内用 `PublicKey::from_sec1_bytes(pubkey)`（或明确文档定位为 raw-hash helper 并改为 `pub(crate)`，同时更新测试）；补充非法点（x≥p、y²≠x³+7）拒绝用例。

### NB-5（Low）路径超过深度上限时报 `InvalidChildKey` 而非 `InvalidPath`

- 位置：`crates/wallet-chain/src/bip32.rs:138-168`（`derive_path`）、`:107-109`（depth 溢出返回 `InvalidChildKey`）
- 证据：独立探针构造 256 段路径 `m/0/0/.../0` → `Err(InvalidChildKey)`（第 255 次派生触发 depth 上限）；`derive_path` 未预先校验段数或映射该错误。路径拒绝本身正确。
- 影响：仅错误分类/可测性不一致；调用方可能将 `InvalidChildKey` 误判为子密钥非法而非路径非法。
- 修复：在 `derive_path` 循环前检查 `rest.split('/').count() <= 255 - self.depth`（或使用 `u16` depth 上限约定），超限返回 `InvalidPath`；补 255/256 段边界测试（当前测试覆盖了坏段但未覆盖段数上限）。

### NB-6（Low）EIP-1559 签名层未约束 accessList 重复/顺序与交易数据规模

- 位置：`crates/wallet-chain/src/tx.rs:106-114`（`validate_eip1559` 仅校验 `chain_id != 0` 与 fee 关系）、`:45-55`（`Vec` 字段无上限）、`:134-148`（accessList 编码不检查重复/排序）
- 证据：`AccessListItem` 为 `Vec`，重复 address / 重复 storage_key / 非排序 / 超大 accessList / 超大 `data` 均原样编码并参与签名；没有长度上限，也未拒绝重复项。RLP 编码本身规范（20/32 字节字符串、空列表 `c0`）。
- 影响：编码与哈希正确；但若签名端展示层或链注册表策略期望 canonical/去重后的 accessList，签名层不会兜底；超大 `data`/accessList 可放大编码与内存（协议层有 64 KiB 请求上限时应可拦截，但 `wallet-chain` 单独作为库无此保护）。客户端对重复/未排序 accessList 的接受策略依链实现而异，不应依赖签名层保证共识层有效性。
- 修复：明确文档边界（由协议层限制请求大小、由展示层核对）；如需在签名层强制，可增加可配置上限（如 `MAX_TX_DATA_BYTES`、`MAX_ACCESS_LIST_ITEMS`）与 `access_list` 去重/排序校验（fail closed），并补对应负向测试。

### NB-7（Info）CSPRNG 失败被映射为 `ChainError::InvalidMnemonic`

- 位置：`crates/wallet-chain/src/mnemonic.rs:48`
- 证据：`getrandom::getrandom(&mut entropy[..]).map_err(|_| ChainError::InvalidMnemonic)?`，RNG 故障与非法助记词共用同一错误码，调用方无法区分系统熵源故障与用户输入错误。
- 修复：新增独立 `ChainError::RngFailed`（或 `EntropyUnavailable`），并更新错误映射测试（若有）。

### NB-8（Info）测试/回归覆盖建议（均非当前缺陷）

- 位置：`crates/wallet-chain/src/tx.rs`、`:394-402`、`:490-508`；`docs/verification/phase-0-increment-2.md §4`
- 证据与建议：
  1. 缺少“归一化前为高 S → low-S 归一化并翻转 parity”的固定 Rust 回归向量。本次独立探针已确认实现正确（见 §4.4），建议将 nonce=0 向量（digest `7dbc5644b83abd32d014d170ba9bdc855c126328c0cb41af0ed6422bef0bb32e`，raw `f86c808504a817c800825208943535...880de0b6b3a76400008026a0f3d5...a03cef...`）加入测试，防止未来升级 k256/替换签名实现时 parity 回归。
  2. EIP-1559 固定向量的来源是仓库内自生成值（未引用外部已发布 KAT）；虽有独立 Python 复算佐证，建议在注释中注明生成方法或换用公开 type-2 向量。
  3. 合约创建（`to=None`）与空 accessList 仅有 roundtrip 断言，未断言精确 raw 字节；`encode_access_list(&[]) == "c0"` 仅有 RLP 层测试。
  4. `DEVELOPMENT.md §5.1` 要求“官方向量 + 负向测试 + fuzz”；当前无 fuzz/property 目标（路径解析、RLP 长度边界、`recover_signer` 任意 r/s/parity、BIP32 派生）。建议下一增量前补 `cargo-fuzz`/`proptest` 基线（不连网）。
  5. BIP32 官方 vector 1 仅覆盖 master / `m/0'` / `m/0'/1`；完整 vector 1 还有 `m/0'/1/2'`、`m/0'/1/2'/2`、`m/0'/1/2'/2/1000000000`，可一并固化。

---

## 3. 规范符合性矩阵

| 依据 | 条款 | 结论 | 证据/备注 |
|---|---|---|---|
| `DEVELOPMENT.md §5.1` | Rust 共享核心；不自研密码学，使用公开审计库；官方向量 + 负向 + fuzz | 部分符合 | 使用 `bip39 2.2.2`、`k256 0.14`、`sha3 0.10.9`、`hmac/sha2`；无自研 secp256k1/Keccak；官方向量 + 负向测试齐全；fuzz 缺失（NB-8.4） |
| `DEVELOPMENT.md §6` Phase 0 | Rust core 骨架：BIP32、secp256k1、EIP-155/1559；测试向量 | 符合 | `wallet-chain` 新增 5 模块 + 33 测试；EIP-712 明确列为下一增量 |
| `DEVELOPMENT.md §7.1/7.2` | 无 seed 泄漏、无未校验广播/自动签名；评审门槛 | 部分符合 | crate 不接触广播/自动签名；助记词 `String` 与临时零化缺口见 NB-1/NB-2，建议下一增量接入前修复 |
| `signer-implementation §3.5` | 24 词 BIP39；`m/44'/60'/0'/0/0`；RFC6979；low-S；chainId；签后清零 | 符合（含零化备注） | 24 词策略经 `validate_mnemonic`/`mnemonic_to_seed_24` 实现；RFC6979 由 k256 确定性实现并经 Python 复算；low-S 与 parity 翻转经高-S 向量验证；临时量零化见 NB-2 |
| `signer-implementation §15` | 24 词 256 bit 熵；默认路径 `m/44'/60'/0'/0/0` | 符合 | `ENTROPY_BYTES=32`、`WORD_COUNT=24`；`derive_eth_account(_, 0)` 路径与测试一致 |
| `chain-support.md §1/§4` | EVM 链 secp256k1、路径统一、EIP-155/1559 必带 chainId、未知类型拒绝 | 符合（本层范围） | chainId=0 拒绝；未支持 type 1（可选）/type 0x7e 等由链注册表/解码层在下一增量处理；本 crate 不负责链白名单 |
| `D12` 助记词策略 | 24 词强制；`mnemonic_to_seed` 仅向量/测试；NFKD/PBKDF2；助记词/seed 用 `Zeroizing` | 部分符合 | 24 词强制、NFKD（bip39 `std`→`alloc`→`unicode-normalization` 默认启用）、PBKDF2 2048 经向量与 Python 验证；助记词 `String` 与 `bip39` zeroize 见 NB-1；helper 暴露面见 NB-3 |
| `D13` BIP32 | 主密钥 HMAC；硬化/普通派生；拒绝 IL≥n、child=0、depth 溢出、index≥2^31；路径严格；`ZeroizeOnDrop` + Debug 脱敏 | 符合 | 逐条核对 `bip32.rs`；独立复算 vector 1 与 Hardhat 账户；boundary/负向测试覆盖；临时量零化见 NB-2，深度错误分类见 NB-5 |
| `D14` 地址/EIP-55 | 地址 = keccak(uncompressed[1..])[12..]；压缩公钥解压；EIP-55 规则 | 符合 | 官方向量 4 条 + 全小写/全大写/混合错误校验和测试；独立 Python Keccak + 地址复算一致；NB-4 为公开 helper 校验建议 |
| `D15` RLP/EIP-155/1559 | RLP 规范；EIP-155 摘要/v/raw/chain_id=0 拒绝；EIP-1559 字段顺序/0x02/accessList/to=None；RFC6979 low-S；yParity 0/1；high-S 拒绝；txHash；recover_signer | 符合 | 官方 EIP-155 向量逐字节匹配；EIP-1559 向量独立 Python 匹配；high-S/零值/越界/非法 parity 全部拒绝；RLP 边界测试含 55/56/256 字节；NB-6 为 accessList 策略/规模建议 |
| `D16` 依赖 | 版本与 cargo-deny | 符合 | `Cargo.lock`：`bip39 2.2.2`、`k256 0.14.0`、`ecdsa 0.17.1`、`elliptic-curve 0.14.3`、`crypto-bigint 0.7.12`、`sha3 0.10.9`、`hmac 0.12.1`、`sha2 0.10.9`、`getrandom 0.2.17`、`zeroize 1.9.2`、`hex 0.4.3`；`cargo-deny`：`advisories ok, bans ok, licenses ok, sources ok` |
| `D17` 下一增量义务 | EIP-712、交易解码/ERC-20/绑定等 | 符合（记录在案） | 本增量未实现项已在验证文档与 D17 明确列为下一增量义务 |
| `docs/verification/phase-0-increment-2.md` | 基线 134 项（cbor 23 / chain 33 / core 47 / protocol 31）等清单 | 一致 | 实测 23 + 33 + 47（44 unit + 3 vectors）+ 31（25 unit + 6 vectors）= 134 passed |

---

## 4. 独立验证证据

### 4.1 本地工具链复跑

环境：

```bash
export RUSTUP_HOME=/tmp/rustup CARGO_HOME=/tmp/cargo RUSTUP_TOOLCHAIN=stable \
       CARGO_TARGET_DIR=/tmp/kp-review2 PATH=/tmp/cargo/bin:$PATH
```

| 命令 | 结果 |
|---|---|
| `cargo test --workspace --all-targets` | **134 passed / 0 failed**：wallet-cbor 23；wallet-chain 33；wallet-core 44 unit + 3 vectors = 47；wallet-protocol 25 unit + 6 vectors = 31 |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | exit 0（无 warning） |
| `cargo fmt --all -- --check` | exit 0 |
| `/tmp/cd/cargo-deny check advisories bans licenses sources` | exit 0：`advisories ok, bans ok, licenses ok, sources ok`；仅有既有的 `duplicate` / `workspace-duplicate` / `license-not-encountered` 级别 warning（`deny.toml` 中 `multiple-versions = "warn"`，非失败项） |

说明：`cargo-deny` 直接运行需把 `PATH` 指向 `/tmp/cargo/bin`（否则报 `failed to run cargo: No such file or directory`，已重跑通过）。

### 4.2 PR #9 CI 状态（`gh pr checks 9`）

- HEAD：`a959c8227e951979778ab547b3dc5a9399583d58`（与本报告复核提交一致）；state `OPEN`，mergeStateStatus `CLEAN`，run `50112532115`。
- required checks 全部 pass：
  - `fmt` pass 5s
  - `clippy` pass 13s
  - `test` pass 22s
  - `schema` pass 7s
  - `supply-chain` pass 50s
  - `lockfile` pass 14s
  - `sbom` skipping（按 `.github/workflows/ci.yml` 设计仅 `push main` / `workflow_dispatch` 运行，非 PR required check）
- `supply-chain` 通过说明 `cargo-deny` 在本 PR 依赖树（含新增 `bip39` / `k256` / `sha3` / `unicode-normalization` / `bitcoin_hashes` 等）上无 RUSTSEC advisory；`ignore = []` 未做任何豁免。

### 4.3 独立 Python 复算（不依赖 Rust / 外部密码库）

脚本：`/tmp/verify_chain.py`（纯标准库 `hashlib` / `hmac`；自实现 Keccak-256（rate=136，pad 0x01）、secp256k1 大整数点运算、RFC6979 deterministic ECDSA、low-S 归一化与 recovery、RLP、BIP39 PBKDF2、BIP32）。

输出摘要（全部断言通过，`PY_EXIT=0`）：

```text
keccak256('') OK
BIP39 zero-entropy 24w/TREZOR seed OK: bda85446c68413707090a52022edd26a...
BIP39 Hardhat 12w seed OK
BIP32 vector 1 m, m/0', m/0'/1 OK
Hardhat address OK: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
EIP-155 digest/r/s/v/raw/txhash/recovery OK; signer: 0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F
EIP-1559 digest/r/s/yParity/raw/txhash/recovery OK
ALL INDEPENDENT VECTORS MATCH
```

- EIP-155：摘要 `daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53`；`r=0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276`；`s=0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83`；`v=37`；raw 与 `tx.rs` 期望值逐字节相等；txHash `33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788`。
- EIP-1559：摘要 `cdce5587bef81d5182b5169292a90a70816ab19a42f5f50cdf8fa8ea6823284b`；`yParity=1`；raw 与 `tx.rs` 固定向量逐字节相等；txHash `e0b1d710c43a5e209724cc6bae2e674e6799b4ad63751ecc4786fc4c47bf15cd`。
- 额外交叉核验 Hardhat 账户索引 0/1/2/7：`0xf39fd6...2266`、`0x709979...79c8`、`0x3c44cd...93bc`、`0x14dc79...9955`，与 Rust 探针及公开 Hardhat 默认账户一致。

### 4.4 Rust 边角探针（独立临时 crate，`/tmp/kp-probe`，不修改仓库）

| 探针 | 结果 |
|---|---|
| 高-S 归一化向量（legacy，key `4646...46`，chain 1，nonce 0） | yParity=1，`s=3cef06a6742d436a0c36ac89ca98197d44e122925ce59947d398172d97ce41cb`，raw `f86c8085...8026a0f3d5...a03cef...`，txHash `1ec0ace262f72c5a1342387c5c0f94cc923a1189104046de45ab83d9db44425b`；与独立 Python 完全一致；`recover_signer` 恢复地址 `9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f`；高-S 孪生（parity 翻转/不翻转）均被拒绝（`true/true`） |
| 多索引派生 `derive_eth_account`（0/1/2/7/2147483647） | 地址与 Python 独立派生一致（映射见上）；2147483647 正常接受 |
| 路径解析 `m/44'/60'/0'/0/3` | depth=5；secret `7c852118...007a6`；addr `0x90f79bf6...b906`；与派生一致 |
| 256 段路径 `m/0/.../0`（256 个 `0`） | `Err(InvalidChildKey)`（拒绝；错误分类见 NB-5） |
| `recover_signer` 输入：r/s 全 0、r/s=0xff..、r=n、s=n | 全部 `Err(RecoveryFailed)` |
| `parse_address` 合法全大写/混合错误校验和 | 全大写接受；错误混合大小写拒绝 |
| `mnemonic_to_seed` 12 词 vs `validate_mnemonic` / `mnemonic_to_seed_24` | 12 词：`seed_ok=true`、`validate_err=true`、`mnemonic_to_seed_24_err=true`（NB-3 证据） |
| `ExtendedPrivateKey` Debug / drop 零化 | 现有单测 `debug_redacts_secret_and_chain_code`、`key_is_zeroized_on_drop` 通过；仅结构体字段，临时量见 NB-2 |

### 4.5 源码审阅结论（逐项）

- **BIP32 数学**：`from_seed` 校验 seed 16..=64B、`IL` 经 `SecretKey::from_slice` 拒绝 0/≥n；`combine_child` 用 `Scalar::from_repr`（拒绝 ≥n）并 `Scalar + Scalar`（elliptic-curve 0.14.3 `scalar/value.rs:315` 使用 `add_mod`，即 mod n），child==0 拒绝；硬化 `0x00||k||(index|0x80000000)`、普通 `compressed||index` 正确；index ≥2^31 与 depth=255 拒绝；路径解析拒绝空段/前导零/大写 M/负号/重复 apostrophe/越界/非数字。
- **k256 0.14 API**：`sign_prehash_recoverable` 走 RFC6979（`ad=b""`），k256 配置 `NORMALIZE_S=true`；`ecdsa-0.17.1/src/hazmat.rs:89-92` 在归一化时 `recovery_id.0 ^= s.is_high()`，与 `tx.rs` 注释一致，并经 §4.4 高-S 向量实测；`SigningKey`/`SecretKey` 为 `ZeroizeOnDrop`（k256/elliptic-curve 源码确认）。`recover_from_prehash` 前显式拒绝 high-S、yParity>1、零 r/s，`Signature::from_slice` 拒绝越界标量（探针验证）。
- **RLP**：单字节 `<0x80` 原样、`0x80+len` / `0xb7+len_of_len` / `0xc0+len` / `0xf7+len_of_len` 边界正确；整数 `minimal_be` 去前导零、0→`0x80`；无前导零缺陷；`encode_list` 对嵌套列表和空列表正确（`c0`）。
- **EIP-155/1559**：字段顺序、type 前缀、`to=None`、accessList 编码、yParity、r/s 最小大端编码、txHash 定义、v 溢出（`2*chain+36` checked_add，边界测试覆盖）与 `chain_id=0` 拒绝均正确；合约创建测试通过。
- **EIP-55/地址**：Keccak-256（非 SHA3-256）空串向量通过；EIP-55 4 条官方向量、混合大小写拒绝、全大小写接受均通过；压缩公钥解压路径校验点合法。
- **错误/Debug/日志**：`ChainError` 变体不含秘密；`ExtendedPrivateKey` `Debug` 脱敏；`DerivedAccount`/交易结构不含秘密；crate 无日志宏调用。

---

## 5. 未验证范围（NOT verified）与局限

- **EIP-712 typed data**：本增量未实现（D17 下一增量义务），未复核。
- **交易解码 / ERC-20 / viewerSummary 实对照 / index↔path↔address 强制绑定**：本增量未实现，未复核。
- **签名端集成路径**：`wallet-core` / `wallet-protocol` 尚未接入 `wallet-chain`（无生产调用方），未验证端到端“生成助记词 → 派生地址 → 构造交易 → 签名 → 响应验签”；因此 NB-1/NB-3 的误用风险未被真实调用图约束。
- **硬件与移动端**：YubiKey（FIDO2 hmac-secret / PIV）、Android StrongBox、iOS Secure Enclave、NFC/BLE/QR 真机路径均不在本增量；未做侧信道/功耗/时序实测。
- **内存零化实测**：未做进程内存转储（gdb/core dump）验证零化实效；NB-1/NB-2 结论基于源码与依赖 crate feature 审阅。
- **Fuzz / property testing**：仓库当前无 fuzz 目标；未执行长时间 fuzz。
- **EIP-2930（type 1）/ EIP-7702 / OP deposit（0x7e）/ 其它链自定义交易类型**：未实现；链注册表与未知类型拒绝属下一增量/独立模块。
- **链上广播与节点兼容性**：未向任何网络广播交易；未在 geth/reth/erigon 上做 RLP 解码回放（编码经独立 Python 复算，但未用第二套客户端解码器验证 accessList/1559 接受策略）。
- **跨平台构建**：仅在 Linux x86_64 stable 工具链验证；未验证 Android/iOS 目标（`getrandom` 平台后端、`#![forbid(unsafe_code)]` 以外无平台代码）。
- **`cargo-audit` / SBOM**：仅运行 `cargo-deny`（advisory db 同源）；SBOM job 在 PR 上按设计 skip，未检查 SBOM 产物。

---

## 6. 签署

- 复核结论：**APPROVE WITH COMMENTS** — 无阻断项；NB-1/NB-2/NB-3 建议在签名端生产路径接入前处理（可在后续小 PR 完成），NB-4..NB-8 为低风险/信息项。
- 复核人：security-reviewer-2
- 日期：2026-12-18
