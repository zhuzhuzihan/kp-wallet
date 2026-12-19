# CI 与供应链门禁

- 适用范围：`wallet` 仓库（Rust workspace：`wallet-cbor` / `wallet-core` / `wallet-protocol`）
- 工作流：[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
- 依赖策略：[`deny.toml`](../deny.toml)
- 工具链：[`rust-toolchain.toml`](../rust-toolchain.toml)
- Schema 校验脚本：[`scripts/ci/validate_schemas.py`](../scripts/ci/validate_schemas.py)
- 依赖更新：[`.github/dependabot.yml`](../.github/dependabot.yml)
- PR 检查清单：[`.github/pull_request_template.md`](../.github/pull_request_template.md)

> 当前阶段本地没有 cargo，GitHub Actions 是唯一的编译 / 测试 oracle。本文档中的工作流尚未在 GitHub 上实际运行；首次 PR 运行结果以 Actions 日志为准。

---

## 1. 触发条件与权限

| 项 | 值 |
|---|---|
| 触发 | `pull_request`（base = `main`）、`push`（`main`）、`workflow_dispatch` |
| 顶层权限 | `permissions: contents: read`（所有 job 只读仓库） |
| 并发 | `concurrency.group: ci-${{ github.workflow }}-${{ github.ref }}`，`cancel-in-progress: true` |
| 运行器 | `ubuntu-latest`（GitHub-hosted） |
| Rust 缓存 | `Swatinem/rust-cache@v2`（`clippy` / `test` / `sbom` job） |
| 第三方 Action | `actions/checkout@v4`、`actions/setup-python@v5`、`actions/upload-artifact@v4`、`Swatinem/rust-cache@v2`、`EmbarkStudios/cargo-deny-action@v2`（均按 major version 固定） |
| Secrets | 工作流不引用任何 `secrets.*`；PR（含 fork PR）只拿到只读 token 且无 secrets |
| 事件限制 | 不使用 `pull_request_target`；所有 checkout 设置 `persist-credentials: false` |

`workflow_dispatch` 只有在 `ci.yml` 已合并到默认分支（`main`）后才会出现在 Actions / `gh workflow run` 中。

---

## 2. 门禁表（Job ID = 检查名 = 必需检查名）

工作流没有设置 job 级 `name:`，因此 GitHub 上的 check name 就是 job id：

| Job ID / 检查名 | 触发 | 执行内容 | 超时 | PR 必需 |
|---|---|---|---|---|
| `fmt` | PR / push main / dispatch | `cargo fmt --all -- --check` | 10 min | 是 |
| `clippy` | PR / push main / dispatch | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 25 min | 是 |
| `test` | PR / push main / dispatch | `cargo test --workspace --all-targets` | 25 min | 是 |
| `schema` | PR / push main / dispatch | Python 3.12 + `jsonschema==4.23.0`，运行 `scripts/ci/validate_schemas.py` | 10 min | 是 |
| `supply-chain` | PR / push main / dispatch | `cargo-deny check advisories bans licenses sources`（`EmbarkStudios/cargo-deny-action@v2`，镜像内置 cargo-deny 0.22.2） | 20 min | 是 |
| `lockfile` | PR / push main / dispatch | `cargo generate-lockfile`（已提交时加 `--locked`），上传 `cargo-lock` artifact，校验 `Cargo.lock` 已提交且与 `Cargo.toml` 解析一致 | 10 min | 是 |
| `android` | PR / push main / dispatch | JDK 17 + Android SDK 35/NDK r27；`cargo ndk` 交叉编译 `wallet-jni`（arm64-v8a / armeabi-v7a / x86_64）；Gradle `assembleDebug`；上传 `kp-wallet-signer-debug-apk` | 40 min | 是 |
| `sbom` | 仅 `push` 到 `main` 或 `workflow_dispatch` | `cargo-cyclonedx 0.5.10` 生成 CycloneDX 1.5 JSON，上传 `sbom-cyclonedx` artifact | 30 min | 否（PR 不运行） |

**必需检查（分支保护 / Ruleset 中配置）**：`fmt`、`clippy`、`test`、`schema`、`supply-chain`、`lockfile`、`android`。

`sbom` 在 PR 上不会运行，**不要**把它设为 PR 必需检查（否则 PR 会永久等待一个不存在的检查）。

所有 Rust job 在运行 cargo 前都会执行：

```bash
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
rustup default stable
rustup show active-toolchain
```

---

## 3. 人工验证门（合并规则）

**CI 永不自动合并、永不自动提交、永不自动 Approve。** 合并只能由人类 reviewer 在以下条件同时满足后手动完成：

1. 至少 1 名 reviewer 已 Approve；
2. 所有必需检查绿色：`fmt`、`clippy`、`test`、`schema`、`supply-chain`、`lockfile`；
3. 高风险改动（密码学、协议、密钥管理、签名流程、依赖变更、CI / 权限变更）已完成安全复核；
4. PR 模板中的人工验证清单已由 reviewer 勾选。

分支保护（`main`）建议配置：

- Require a pull request before merging（Required approvals ≥ 1）
- Dismiss stale pull request approvals when new commits are pushed
- Require review from Code Owners（如后续加入 `CODEOWNERS`）
- Require status checks to pass before merging，并勾选上述 6 个检查
- Require branches to be up to date before merging
- Require conversation resolution before merging
- Do not allow bypassing the above settings
- **Allow auto-merge：关闭**
- Allow force pushes / Allow deletions：关闭

禁止事项：`gh pr merge --auto`、任何自动合并 Action、CI 中 `git commit` / `git push` / `git tag`、在 PR job 中引用 secrets。

---

## 4. `gh` 命令（查看、重跑、下载产物）

```bash
# 查看 PR 的所有检查状态
gh pr checks <PR_NUMBER>

# 只显示必需检查
gh pr checks <PR_NUMBER> --required

# 持续等待直到全部完成（建议 10s 轮询）
gh pr checks <PR_NUMBER> --watch --interval 10

# 机器可读输出（列出未通过的检查）
gh pr checks <PR_NUMBER> --json name,state,bucket,link \
  --jq '.[] | select(.bucket != "pass")'

# 查看 PR 的评审状态 / 合并状态 / 检查汇总
gh pr view <PR_NUMBER> --json reviewDecision,mergeStateStatus,statusCheckRollup

# 列出本分支的 CI 运行
gh run list --workflow=ci.yml --branch feat/phase0-increment-1 --limit 5

# 查看某个 run 的失败日志
gh run view <RUN_ID> --log-failed

# 重跑失败 job（只重跑同一 commit；推送新 commit 会触发新的 run）
gh run rerun <RUN_ID> --failed

# 等待某个 run 结束并返回其退出状态
gh run watch <RUN_ID> --exit-status

# 下载 Cargo.lock 引导产物 / SBOM 产物
gh run download <RUN_ID> -n cargo-lock -D /tmp/kp-lock
gh run download <RUN_ID> -n sbom-cyclonedx -D /tmp/kp-sbom

# 手动触发完整工作流（含 sbom；仅在 ci.yml 已位于默认分支后可用）
gh workflow run ci.yml --ref main
```

---

## 5. 本地复现各门禁

```bash
# 工具链（与 rust-toolchain.toml 一致）
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
rustup default stable

# fmt
cargo fmt --all -- --check

# clippy
cargo clippy --workspace --all-targets --all-features -- -D warnings

# test
cargo test --workspace --all-targets

# schema
python3 -m pip install "jsonschema==4.23.0"
python3 scripts/ci/validate_schemas.py

# supply-chain（与 CI 镜像内置版本一致：cargo-deny 0.22.2）
cargo install cargo-deny --version 0.22.2 --locked
cargo deny check advisories bans licenses sources

# lockfile（验证已提交的 Cargo.lock 与 Cargo.toml 一致）
cargo generate-lockfile --locked
git diff --exit-code -- Cargo.lock

# sbom
cargo install cargo-cyclonedx --version 0.5.10 --locked
cargo cyclonedx --format json --spec-version 1.5 --all-features --target all \
  --override-filename kp-wallet-sbom
```

> 本地没有 cargo 时跳过以上 Rust 命令，以 GitHub Actions 结果为准。

---

## 6. `Cargo.lock` 引导流程（首次 PR 预期失败）

本仓库首次提交的代码 PR 尚未包含 `Cargo.lock`。`lockfile` job 的行为：

1. 若 `Cargo.lock` 未被 git 跟踪：运行 `cargo generate-lockfile` 生成引导 lockfile；若已跟踪：运行 `cargo generate-lockfile --locked`，只验证 lockfile 与 `Cargo.toml` 一致，**不会**因为上游发布新版本而把已锁定的依赖升级（否则每次上游发版都会随机变红）；
2. 无论后续校验是否通过，只要生成了 / 存在 `Cargo.lock`，就上传 artifact `cargo-lock`（保留 7 天）；
3. 校验 `Cargo.lock` 已被 git 跟踪且工作区没有未提交的 lockfile 变更；
4. 未提交时 job 以明确错误退出：`Cargo.lock is not committed...`。

因此**首次 PR 的 `lockfile` 检查会红，这是预期行为**，不是工作流故障。`supply-chain` job 在没有 `Cargo.lock` 时会先生成临时 lockfile 再跑 `cargo-deny`，因此它可以在引导 PR 上正常给出依赖审计结果。

### 引导步骤（在 PR 上由团队 / lead 执行）

```bash
# 1. 找到该分支的 CI run
gh run list --workflow=ci.yml --branch feat/phase0-increment-1 --limit 5

# 2. 下载 lockfile job 上传的 artifact（artifact 名：cargo-lock）
gh run download <RUN_ID> -n cargo-lock -D /tmp/kp-lock
cp /tmp/kp-lock/Cargo.lock ./Cargo.lock

# 3. 人工检查后提交到功能分支（仅人工执行，CI 不会自动提交）
git add Cargo.lock
git commit -m "chore: commit Cargo.lock (CI bootstrap)"
git push origin feat/phase0-increment-1

# 4. 推送会触发新的 CI run；等待并确认 lockfile 变绿
gh pr checks <PR_NUMBER> --watch --interval 10
```

也可以在 GitHub Actions 页面：该 run → Artifacts → `cargo-lock` → 下载 zip，解压得到 `Cargo.lock`。

若本地有 cargo，等价做法：

```bash
cargo generate-lockfile
git add Cargo.lock
git commit -m "chore: commit Cargo.lock (CI bootstrap)"
git push origin feat/phase0-increment-1
```

后续依赖变更：在本地或 CI 重新生成 `Cargo.lock` 并提交；`lockfile` job 会持续校验 lockfile 与 `Cargo.toml` 一致。`Cargo.lock` 提交后，可进一步在 `clippy` / `test` / `supply-chain` 中使用 `--locked`（Phase 1 收紧项）。

---

## 7. SBOM 策略

| 项 | 内容 |
|---|---|
| 触发 | 仅 `push` 到 `main`，或手动 `workflow_dispatch`；PR 上不运行 |
| 工具 | `cargo-cyclonedx` 0.5.10（`cargo install cargo-cyclonedx --version 0.5.10 --locked`） |
| 命令 | `cargo cyclonedx --format json --spec-version 1.5 --all-features --target all --override-filename kp-wallet-sbom` |
| 输出 | 每个 workspace crate 一份 CycloneDX 1.5 JSON：`crates/wallet-cbor/kp-wallet-sbom.json`、`crates/wallet-core/kp-wallet-sbom.json`、`crates/wallet-protocol/kp-wallet-sbom.json` |
| Artifact | 名称 `sbom-cyclonedx`，包含 `**/kp-wallet-sbom.json`，保留 90 天 |
| 存储 | 仅作为 GitHub Actions artifact 保存，不提交进 git，不上传到任何第三方服务 |
| 必需检查 | 否（PR 不运行） |
| 下载 | `gh run download <RUN_ID> -n sbom-cyclonedx -D /tmp/kp-sbom` |

说明：

- 该 job 较慢（`cargo install cargo-cyclonedx` 需编译），因此只在 main 分支或手动触发时运行；PR 由 `supply-chain` 门禁覆盖依赖风险。**引导 PR 上 `sbom` 会被跳过**（非 push 到 main），合并到 `main` 后由 push 触发生成；如需在合并前验证，只能在合并后通过 `workflow_dispatch` 手动触发。
- SBOM 描述 workspace 各 crate 及其传递依赖（含 license、purl、校验和），依赖 `Cargo.lock`；缺少 lockfile 时会先生成临时 lockfile。
- 发布阶段（Phase 1+）将 SBOM artifact 附加到 GitHub Release，并在需要时合并为单份 workspace SBOM（CycloneDX CLI merge）。

---

## 8. Schema 校验约定（`schema` job）

`scripts/ci/validate_schemas.py` 的规则：

1. **Schema 合法性**：扫描 `signer/docs/**/*.schema.json`，每个文件必须是：
   - 合法 JSON（严格解析：UTF-8、拒绝重复 key、拒绝 `NaN` / `Infinity`）；
   - `$schema` 为 `https://json-schema.org/draft/2020-12/schema`；
   - 声明非空字符串 `$id`，且所有 schema 的 `$id` 唯一；
   - 不包含外部 `$ref`（只允许 `#...` 本地引用，保证离线校验）；
   - 通过 `jsonschema.Draft202012Validator.check_schema()`。
2. **必需 schema**：以下 4 个文件必须存在：
   - `signer/docs/envelope.schema.json`
   - `signer/docs/protocol/sign-request.schema.json`
   - `signer/docs/protocol/sign-response.schema.json`
   - `signer/docs/protocol/watch-only.schema.json`
3. **测试向量**：扫描（目录不存在则跳过）：
   - `crates/wallet-core/tests/vectors/**/*.json`
   - `crates/wallet-protocol/tests/vectors/**/*.json`
   - `crates/wallet-cbor/tests/vectors/**/*.json`
   所有 JSON 文件都做严格解析（重复 key、非法常量、语法错误直接失败）。
4. **Fixture schema 校验（opt-in）**：fixture 顶层对象带以下任一 marker 时，去掉 marker 后按对应 schema 校验：
   - `"$schema": "<schema 的 $id>"`，例如 `"$schema": "https://schemas.local/kp-wallet/envelope-v1.json"`；
   - `"schema": "<schema 路径或文件名>"`，例如 `"schema": "envelope.schema.json"`、`"schema": "protocol/sign-request.schema.json"`。
   
   没有 marker 的向量文件（KAT 数组、CBOR hex、负向用例集合等）只做 JSON 解析，不做 schema 校验。
   **负向向量不要加 marker**（除非它期望通过 schema）；负向用例保持普通 KAT 数据即可。

示例（合法 envelope fixture，带 marker）：

```json
{
  "$schema": "https://schemas.local/kp-wallet/envelope-v1.json",
  "v": 1,
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "mode": "yubikey+pin",
  "kdf": { "...": "..." },
  "factors": { "...": "..." },
  "aead": { "...": "..." },
  "meta": { "...": "..." }
}
```

校验时 `$schema` 会被移除，再按 `envelope.schema.json` 校验其余字段。

---

## 9. 依赖与供应链策略（`deny.toml` + `supply-chain` job）

### 9.1 许可证（`[licenses]`）

全局允许：

`MIT`、`Apache-2.0`、`BSD-2-Clause`、`BSD-3-Clause`、`ISC`、`Unicode-3.0`、`Zlib`、`MPL-2.0`、`CC0-1.0`、`Unlicense`

- 未在列表中的许可证一律拒绝（包括无许可证 / 无法识别的 LICENSE 文件）。
- **BSL-1.0 未加入全局允许列表**：它本身是宽松、OSI 认可的许可证，与闭源钱包兼容，但当前依赖不需要它；只有当某个经评审的依赖必须使用时，才通过 per-crate `exceptions` 加入（须走 PR 评审并更新本文档）。
- workspace 三个 crate 继承根 `Cargo.toml` 的 `license = "LicenseRef-Proprietary"`，通过 `exceptions` 单独放行，不污染第三方 crate 的允许列表；同时设置 `[licenses.private] ignore = true`，`publish = false` 的私有 crate 自动跳过许可证检查（其第三方依赖仍会被检查）。
- 新增许可证 / exception 必须走 PR 评审并说明理由。

### 9.2 安全公告（`[advisories]`）

- `yanked = "deny"`：`Cargo.lock` 中不允许出现被 yank 的版本。
- 漏洞公告始终为 deny（cargo-deny 0.22 中漏洞级别不可配置为忽略，只能逐条写入 `ignore`）。
- `unsound = "all"`：整个依赖图出现 unsound 公告即失败。
- `unmaintained = "workspace"`：workspace 直接依赖的 unmaintained 公告失败；传递依赖的 unmaintained 只报告不阻断（避免因上游停更阻塞开发，Phase 1 视审计结果收紧为 `all`）。
- `ignore = []`：默认不豁免任何公告。需要豁免时必须写 `{ id = "RUSTSEC-...", reason = "...", expiry = "YYYY-MM-DD" }` 并经安全复核。

### 9.3 Bans（`[bans]`）

- `wildcards = "deny"`：禁止 `*` 版本依赖。
- `allow-wildcard-paths = true`：允许 workspace 内部 path 依赖（cargo-deny 仅对 `publish = false` 的私有 crate 豁免 path 依赖的 wildcard 检查）。
  **要求：三个 workspace crate 的 `Cargo.toml` 必须设置 `publish = false`**（或给 path 依赖同时写明 `version`）。否则 `supply-chain` 会把 workspace 内部 path 依赖判为 wildcard 并失败。
- `multiple-versions = "warn"`（**选择 warn 而非 deny 的原因**）：
  - workspace 需要同时面向 Linux CI、Android、iOS；cargo-deny 默认检查所有 target 的依赖图，跨平台 glue crate（如 `windows-sys`、`syn`、`rand_core` 等）出现多版本是常态，并不等同于安全缺陷；
  - Phase 0 尚无 `Cargo.lock`，本地无 cargo，无法提前评审完整依赖图并维护 `skip` 列表；直接 deny 会让每个 PR 因传递依赖抖动而失败；
  - 因此当前把重复版本作为 `supply-chain` 日志中的 warning 暴露出来；**`Cargo.lock` 提交后，Phase 1 将升级为 `multiple-versions = "deny"` 并配合经评审的 `skip` / `skip-tree` 列表**。
- `[bans.workspace-dependencies]`：`duplicates = "warn"`、`include-path-dependencies = false`、`unused = "warn"`。当前各 crate 自行声明依赖版本；等根 `Cargo.toml` 引入 `[workspace.dependencies]` 并统一 `workspace = true` 后再改为 `deny`。
- `allow` / `deny` 列表目前为空；需要封禁特定 crate 时在此添加并写明 `reason` / `use-instead`。

### 9.4 来源（`[sources]`）

- `unknown-registry = "deny"`、`unknown-git = "deny"`。
- `allow-registry = ["https://github.com/rust-lang/crates.io-index"]`（crates.io 唯一允许来源）。
- `allow-git = []`：禁止 git 依赖；确需临时 patch 时走评审并在 PR 中说明。

### 9.5 依赖更新（Dependabot）

`.github/dependabot.yml` 每周（周一 03:00 UTC）检查：

- `cargo`：minor + patch 合并为一个 PR，major 单独 PR；上限 5 个 open PR；
- `github-actions`：所有 action 更新合并为一个 PR；上限 5 个 open PR。

Dependabot 提交的 PR 与普通 PR 一样必须通过全部门禁和人工评审，不会自动合并。`Cargo.lock` 提交前，cargo 生态的 Dependabot PR 可能无法正确更新 lockfile；lockfile 落地后生效。

---

## 10. 已知风险与后续收紧项

1. **首次 PR `lockfile` 预期为红**：按第 6 节下载 `cargo-lock` artifact 并提交 `Cargo.lock` 后变绿；这是设计内的 bootstrap 流程。
2. **workspace crate 必须 `publish = false`**：`wildcards = "deny"` 下，若 crate 未标记私有且 path 依赖未写 `version`，`supply-chain` 会失败。由各 crate 负责人补 `publish = false`（根 `Cargo.toml` 的 `[workspace.package]` 也可统一声明）。
3. **`multiple-versions` 目前为 warn**：lockfile 提交后升级为 deny + 评审过的 `skip` 列表（Phase 1）。
4. **工作流尚未实际运行**：本地无 cargo；首次 PR run 是第一次真实编译 / clippy / test 结果，代码问题应修代码而不是放宽门禁。
5. **`stable` 工具链会浮动**：`rust-toolchain.toml` 按要求使用 `stable`；首轮 CI 通过后建议固定到具体 stable 版本号以提高可复现性，并同步更新工作流中的安装命令。
6. **第三方 Action 仅按 major tag 固定**：`cargo-deny-action@v2` 为 Docker action（当前镜像内置 cargo-deny 0.22.2）；后续可改为 commit SHA 固定。Dependabot 会提 action 更新 PR。
7. **SBOM 为 per-crate 输出**：当前上传 3 份 JSON（每个 crate 一份），不是单一合并 BOM；发布前可按需用 CycloneDX CLI 合并。
8. **`workflow_dispatch` 需先合并到 main**：`ci.yml` 进入默认分支后才能用 `gh workflow run ci.yml --ref main` 手动触发。
9. **许可证失败处理**：若新增依赖不在 allowlist（如 BSL-1.0、OpenSSL、GPL 系），`supply-chain` 会失败；优先替换依赖，确需使用时经安全 / 法务评审后加 per-crate exception 并更新本文档。


---

## 9. Android 签名端 APK 构建与下载（`android` job）

- 触发：PR / push main / workflow_dispatch；必需检查名 `android`。
- 工具链：JDK 17（temurin）、Android SDK `platforms;android-35`、`build-tools;35.0.0`、`ndk;27.0.12077973`、Rust stable + 三个 Android target、`cargo-ndk`、Gradle 8.10.2。
- 原生库：`cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o signer/android/app/src/main/jniLibs build --profile android-release -p wallet-jni`（`android-release` 继承 release 但 `panic = "unwind"`，JNI `catch_unwind` 生效）（不把 `.so` 提交进 git）。
- APK：`gradle -p signer/android assembleDebug --no-daemon`；产物 `signer/android/app/build/outputs/apk/debug/app-debug.apk`（debug 签名，仅供原型测试）。
- 下载与安装：

```bash
# 查看 PR 的运行
gh pr checks <PR_NUMBER>
gh run list --workflow=ci.yml --branch feat/phase0-android-signer --limit 5

# 下载 APK artifact（保留 14 天）
gh run download <RUN_ID> -n kp-wallet-signer-debug-apk -D /tmp/kp-apk
ls -lh /tmp/kp-apk/*.apk

# 真机安装（需开启 USB 调试）
adb install -r /tmp/kp-apk/app-debug.apk

# 模拟器（x86_64）安装
adb install -r /tmp/kp-apk/app-debug.apk
```

- 核验清单：`docs/verification/phase-0-android-signer-1.md`；原型边界见 `signer/android/README.md` 与 `docs/decisions/phase-0-freeze.md` D19。
