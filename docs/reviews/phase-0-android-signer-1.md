# Phase 0 · Android 签名端 Increment A1 — 独立安全复核（PR #11）

- 复核对象：`feat/phase0-android-signer` → `main`，PR #11
- 复核提交：`c62e87947631a32d277505cadb2763df1f632b44`（初始审阅）；最终复核提交：`98d31515cd7ffefc4420f80e13ac97dfb295dd3a`（PR #11 HEAD，见 §8）
- 复核人：security-reviewer-3（独立复核，只读；仅写入本报告，未修改代码、测试、CI 或其它文档；未 commit/push）
- 复核日期：2026-12-18
- 结论：**APPROVE WITH COMMENTS（最终提交 `98d3151`，无阻断发现）**；历史：`c62e879` 初始审阅为 **BLOCK（B-1）**；工作树 delta 与 `98d3151` 已修复 B-1 / NB-1 / NB-10，新 CI 与新 APK 已验证（§8）。

> **复核 delta（2026-12-18，工作树未提交；最终结论以 §8 为准）**：lead 在工作树修复了 B-1 与 NB-1（`WalletAppState.kt` / `MainActivity.kt` / `Cargo.toml` / `.github/workflows/ci.yml` / `docs/ci.md` / `signer/android/README.md`）。复核确认：
> - **B-1 已解决（代码审阅 + 逻辑推演）**：`onBackground()` 不再因 `busy` 直接返回；`runIo` 捕获 `inputEpoch` 并在 epoch 变化时丢弃陈旧结果；`MainActivity.onStart()` 调用 `onForeground()` 重新同步锁屏态；`lock()` 不再清零 `failedUnlocks`/`backoffUntil`。
> - **NB-1 已解决（待新 APK 验证）**：新增 `[profile.android-release]`（继承 release，`panic = "unwind"`），CI `cargo ndk` 改用 `--profile android-release`；`cargo check --profile android-release -p wallet-jni` 本地通过。
> - **遗留**：新增 NB-10（后台取消解锁时未累计失败次数，可绕过退避计数，非阻断）；NB-2/3/4/5/6/7/8/9 仍开放；当前 CI APK `50186618061` 来自修复前的 `c62e879`，尚未包含本 delta，需提交后重跑 `android` job 并抽检新 APK（确认 `android-release`/unwind，旧 APK 仍含 `panic_abort`）。
> - 工作树改动尚未提交，也未经 CI 绿色验证；合并前必须 commit + 新 CI run 全绿 + 新 artifact 复核。以下第 1 节保留对 `c62e879` 的原始阻断记录并标注工作树修复状态。
 
> 阻断项（修复前）：后台生命周期锁屏/清理在任意后台任务（`busy`）运行期间被 `if (busy) return` 跳过，导致解锁或创建/恢复流程在切后台后仍可完成并停留在已解锁首页。其余密码学核心、JNI 符号与边界、APK 清单/权限、CI 门禁均通过；详见下文。

---

## 0. 结论摘要

- **阻断（B-1，High；c62e879 原审，工作树已修复）**：`WalletAppState.onBackground()` 在 `busy == true` 时直接返回（`WalletAppState.kt:276-277`）。解锁、创建、恢复、自检都在单线程 `ioExecutor` 上运行 Argon2id（`m=131072 KiB, t=3`）或自检向量，切后台后 `MainActivity.onStop()` 不触发 `lock()`/`clearMnemonic()`；这些任务完成后的 `mainHandler.post` 仍把状态切换为 `Screen.Home` 并写入 `addressEip55`（解锁 `WalletAppState.kt:579-597`；创建/恢复 `WalletAppState.kt:507-529`）。返回前台即看到已解锁首页，且创建/恢复进行中的助记词状态未被后台清理。该行为与 README §1/§7、诊断页文案“进入后台即清除解锁状态并回到 PIN 锁屏”以及 `docs/verification/phase-0-android-signer-1.md` §4 生命周期要求直接矛盾。
- **非阻断（c62e879 原始审阅 9 项 + 工作树新增 NB-10，共 10 项；NB-1 已在工作树修复）**：NB-1 release `panic = "abort"` 使 JNI 的 `catch_unwind` 保护失效（**工作树已改为 `android-release` unwind，待新 APK 验证**）；NB-2 PIN 退避计数只在 ViewModel，进程杀死/强制停止即清零；NB-3 `k_tee` 以十六进制 Kotlin `String` 传给 JNI，无法清零（与“明文只在 ByteArray”表述不符）；NB-4 恢复助记词使用默认系统 IME/可复制文本框；NB-5 创建 Mode A 密钥前未校验设备安全锁屏；NB-6 `VaultStore.delete()` 忽略删除返回值且 UI 可能虚报删除成功；NB-7 信封读取无 64 KiB 上限且在 `lock()`/后台回调中有主线程磁盘/JSON 处理；NB-8 API 28–30 已有 alias 的安全等级按“请求等级”推断，可能把 TEE 写成 strongbox；NB-9 CI action 仅按 tag 固定、`cargo-ndk` 未固定版本、Gradle 分发无校验和；NB-10（工作树修复引入）后台丢弃解锁结果时未累计 `AEAD_FAILED`，可绕过失败退避计数。
- **工作树 delta**：B-1 修复逻辑复核通过（详见 §1 末尾），NB-1 修复文件与本地 `cargo check --profile android-release -p wallet-jni` 通过；`cargo test --workspace --all-targets` 在工作树复跑仍 **142 passed / 0 failed**；尚未 commit、未产生新 CI APK。
- **CI**：run `50186618061`（HEAD `c62e879`）全部 required checks 通过（`fmt` / `clippy` / `test` / `schema` / `supply-chain` / `lockfile` / `android`）；`sbom` 按条件跳过。
- **独立 Rust 门禁**：在独立 `CARGO_TARGET_DIR=/tmp/kp-review3` 下 `cargo test --workspace --all-targets` **142 passed / 0 failed**；`clippy --workspace --all-targets --all-features -- -D warnings` 通过；`fmt --all -- --check` 通过；`/tmp/cd/cargo-deny check advisories bans licenses sources` 通过（仅 duplicate / unmatched-license 警告，`advisories ok, bans ok, licenses ok, sources ok`）。
- **APK 产物**：`app-debug.apk`，25,548,938 字节，SHA-256 `9762e935ab6421130f76b55021d377e4f2a1ebe7fd61d9ab24bbafb6c5aac55f`；merged manifest 零权限、仅 `MainActivity` 导出、`allowBackup=false` / `fullBackupContent=false` / `usesCleartextTraffic=false`；三 ABI 均含 `libwallet_jni.so`，`nm -D` 恰好 6 个 JNI 导出；v2 签名验证通过（Android Debug 证书），zipalign 通过。
- **未验证**：真机/模拟器运行时 UI 与生命周期实测、StrongBox 硬件实测与 attestation、`DEVICE_CREDENTIAL` / `BiometricPrompt` / auth-per-use、二维码/请求审核/签名流程（按范围缺席）、真实内存清零与进程死亡行为、备份/D2D 真机行为、Gradle 依赖 CVE 扫描（仅 Rust `cargo-deny`）。

---

## 1. 阻断发现（Blocking）

### B-1（High / Blocking；c62e879，工作树已修复）后台锁屏与助记词清理在 `busy` 时被跳过，解锁/创建可在后台完成后停留首页

- 位置：
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:276-277`：`fun onBackground() { if (busy) return ... }`
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:166-180`：`runIo()` 设置 `busy = true`，完成时 `mainHandler.post { busy = false; onDone(result) }`
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:579-597`：解锁完成回调写 `addressEip55`、`path`、`screen = Screen.Home`
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:507-529`：创建/恢复完成回调写入信封、`addressEip55`、`clearMnemonic()`、`screen = Screen.Home`
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:454-506`（`setupWalletWithPin` 的两次 Argon2id：seal + verify）与 `562-578`（`attemptUnlock` 的 Argon2id 解锁）
  - `signer/android/app/src/main/java/com/kpwallet/signer/MainActivity.kt:71-77`：`onStop()` 直接调用 `appState.onBackground()`
  - 声明对照：`signer/android/README.md:31`（“onStop ... locks ... in-progress onboarding material ... cleared”）、`signer/android/README.md:236`、`signer/android/README.md:302`、`signer/android/app/src/main/java/com/kpwallet/signer/ui/WalletScreens.kt:273-274`（诊断页“进入后台即清除解锁状态并回到 PIN 锁屏”）；`docs/verification/phase-0-android-signer-1.md` §4 要求 onStop 锁屏/清理。
- 证据（代码路径）：
  1. 在解锁页输入正确 PIN 并点“解锁”：`attemptUnlock` 在 `ioExecutor` 上执行 Argon2id（128 MiB、t=3，真机耗时可达秒级），期间 `busy == true`。
  2. 此时按 Home/切后台：`MainActivity.onStop()` 调用 `appState.onBackground()`，命中 `if (busy) return`，不执行 `lock()`、不递增 `inputEpoch`、不切 `screen = Screen.Unlock`。
  3. Argon2id 完成，`runIo` 的 `mainHandler.post` 仍执行，`attemptUnlock` 的 `onSuccess` 将 `addressEip55/path` 写入并设置 `screen = Screen.Home`（`WalletAppState.kt:586-596`）。
  4. 用户回到前台时 `MainActivity` 未在 `onStart`/`onResume` 复核锁屏状态，直接渲染 `Screen.Home`，无需再次输入 PIN；`envelopeJson`、`envelopeMeta`、`addressEip55` 均保留。
  5. 同一窗口同样适用于 `setupWalletWithPin`（`busy` 期间切后台，完成后直接 `Screen.Home`）以及 `beginCreate`/`submitRestore`/`refreshDiagnostics`（完成回调在后台改变界面；`CreateMnemonic`/`RestoreInput` 状态未被清理，`beginCreate` 成功回调还会在后台写入 `mnemonicWords`/`mnemonicString` 并停留在显示助记词页）。`beginCreate` 只是等待 `generateMnemonic`，窗口小但存在；`setupWalletWithPin` 与 `attemptUnlock` 的 Argon2id 窗口稳定存在。
- 影响：
  - 后台锁屏契约被绕过：已解锁状态在切后台后仍保留，返回前台直接进入 Home；任何在 `attemptUnlock` 进行中触发的切后台都让“回前台必须重新过 PIN 锁屏”失效。
  - 创建/恢复时 `mnemonicWords`、`mnemonicString`（以及 `pendingRestore`）在后台期间未被清除；在创建流程中返回前台甚至仍停留在助记词页面（默认遮蔽，但可按住显示）。
  - 诊断自检、删除等 `busy` 操作的完成回调也会在后台改写 UI 状态；这使 `onStop` 生命周期保证依赖“没有任务在跑”这一不可由用户保证的条件。
- 修复（必须）：
  1. 删除 `onBackground()` 开头的 `if (busy) return`。无论是否 `busy`，都执行 `inputEpoch += 1`，并记录 `backgroundedAt = SystemClock.elapsedRealtime()` / `lockPending = true`。
  2. 若 `busy`，在 `runIo` 完成回调（`mainHandler.post`）应用结果前检查 `lockPending`：
     - 解锁（`attemptUnlock`）：丢弃结果（不写 `addressEip55`/`screen = Home`），保持/切回 `Screen.Unlock`，`failedUnlocks` 按真实 `AEAD_FAILED` 更新但不要把成功态带到前台；
     - 创建/恢复（`setupWalletWithPin`）：若信封已原子写入，则写入完成后立即走 `lock()`（或 `clearMnemonic()` + `Screen.Unlock`/`Onboarding`）；不要把 `Screen.Home` 呈现在未重新解锁的前台；
     - `beginCreate`/`submitRestore`/`refreshDiagnostics`：若 `lockPending`，不写入界面敏感态，清 `mnemonicWords`/`mnemonicString`/`pendingRestore`，回到 `loadExistingOrOnboarding()` 的锁屏/初始态。
  3. 在 `onBackground()` 中立即清空 `mnemonicWords`、`confirmQuestions`、`mnemonicString`、`pendingRestore`（即使在 `busy` 中）；任务闭包持有的局部 `mnemonic` 无法从外部清零，但不应再把结果写回状态。
  4. 可选：在 `MainActivity.onStart()`/`onResume()` 增加一次 `if (lockPending || screen == Home && ... ) lock()` 的兜底，或在 `onStop` 时调用 `appState.onBackground()` 并让 `runIo` 完成后强制锁定；增加可测的 `backgrounded` 状态位而不是依赖 `busy`。
  5. 增加回归测试/手工用例：解锁进行中（Argon2id 尚未完成）按 Home → 等待 10 秒 → 返回 → 必须是解锁页且无 `addressEip55`；创建/恢复进行中按 Home → 返回 → 必须回到锁屏/初始页，助记词状态已清空。
- **工作树修复复核（2026-12-18，未提交）**：
  - 变更位置（工作树）：`WalletAppState.kt:150-151,169-205`（`backgrounded` 标志；`runIo` 捕获 `epoch`；epoch 不一致时丢弃结果，且在非后台时 `resyncLockedStateFromDisk()`）、`WalletAppState.kt:301-321`（`onBackground()` 不再 `if (busy) return`，总是 `inputEpoch += 1`，`Home/Diagnostics/Settings/Unlock` 统一 `lock()`，onboarding 状态清除后 `loadExistingOrOnboarding`）、`WalletAppState.kt:324-337`（`onForeground()`）、`WalletAppState.kt:696-710`（`lock()` 保留 `failedUnlocks`/`backoffUntil`）、`MainActivity.kt:71-76`（`onStart()` 调用 `appState.onForeground()`）、`MainActivity.kt:78-85`（`onStop()` 注释/行为）。
  - 推演确认：
    - 解锁进行中切后台：`onBackground` → `backgrounded=true`、`inputEpoch++` → `lock()`（`screen=Unlock`，清空 `addressEip55`，保留退避）；Argon2id 完成后 `runIo` 发现 `epoch != inputEpoch` → 不调用 `onDone`，不写 Home/地址；`onStart` → `onForeground` 清/重载到 `Unlock`。若用户在任务完成前返回，`onForeground` 因 `busy` 提前返回；任务完成时 `backgrounded` 已为 false，epoch 不一致走 `resyncLockedStateFromDisk()` → `Unlock`。**不再出现后台完成后解锁首页**。
    - 创建/恢复进行中切后台：`onBackground` 清 `mnemonicWords`/`mnemonicString`/`pendingRestore` 并 `loadExistingOrOnboarding()`；in-flight `setupWalletWithPin` 的结果被 epoch 检查丢弃（`VaultStore.writeAtomic` 在 `onDone` 内，故不会写入新信封）；返回前台为 `Unlock`（已有旧信封）或 `Onboarding`。旧信封不被覆盖；无旧信封时不会留下半成品信封。
    - 诊断/删除等 `busy` 操作切后台：同上丢弃结果；删除任务即使已在 block 内删除文件，返回后 `resyncLockedStateFromDisk()`/`loadExistingOrOnboarding()` 依据磁盘状态落到 `Onboarding`/`Unlock`，不会解锁 Home。
    - 旋转（`isChangingConfigurations`）：不触发 `onBackground`，ViewModel 保留计数/退避，行为不变（仍非绕过）。
  - 该修复**解决 B-1**；但 `runIo` 丢弃 stale 结果时如果 `attemptUnlock` 实际得到 `AEAD_FAILED`，不会执行 `onFailure` 的 `failedUnlocks += 1`（见 NB-10），需在提交前或后续修补。当前工作树尚未提交/未经 CI。

---

## 2. 非阻断发现（Non-blocking）

### NB-1（Medium；工作树已修复）JNI panic 捕获在 release 构建中因 `panic = "abort"` 失效，文档/清单声称“panic 被捕获”不准确

- 工作树状态（2026-12-18）：已修复 — `Cargo.toml:23-27` 新增 `[profile.android-release] inherits = "release"`、`panic = "unwind"`；`.github/workflows/ci.yml:220` 改为 `cargo ndk ... build --profile android-release -p wallet-jni`；`docs/ci.md:346` 与 `signer/android/README.md:77-81` 同步说明。已本地执行 `cargo check --profile android-release -p wallet-jni`（退出码 0）确认 profile 可编译；**待新 CI run 产物验证**：现有 APK `50186618061` 仍为 `c62e879` 的 `release`/panic-abort 构建（`strings` 含 `panic_abort`），新 APK 应确认不含 `panic_abort` 且包含 unwind 运行时。
- 位置（修复前）：
  - `Cargo.toml:16-21`：`[profile.release] ... panic = "abort"`
  - `crates/wallet-jni/src/lib.rs:512-533`：`guarded_jstring()` 使用 `catch_unwind(AssertUnwindSafe(...))`，注释声明 “Any panic becomes ... INTERNAL_ERROR and never unwinds into the JVM”；`lib.rs:563` 的 `validateMnemonic` 同样使用 `catch_unwind`
  - `docs/verification/phase-0-android-signer-1.md:57`：要求“panic 被捕获，返回错误 JSON，不跨边界 unwind”
  - `signer/android/README.md` 与 `docs/decisions/phase-0-freeze.md` 未说明 release profile 为 `panic = "abort"`（也未把 JNI panic 捕获列为已验证项）
- 证据：
  - CI 用 `cargo ndk ... build --release -p wallet-jni` 生成 APK 内 `.so`；release profile 为 `panic = "abort"`。
  - 解包 APK 后 `strings lib/arm64-v8a/libwallet_jni.so` 含 `.../library/panic_abort/src/lib.rs`、`aborting due to panic at`，确认产物为 abort 运行时。
  - 在 `panic=abort` 下，`catch_unwind` 不会捕获 panic，任何 panic 直接终止进程（SIGABRT）；`guarded_jstring` 的降级 JSON 分支只在 unwind profile（dev/test）有效。本次本地 `cargo test` 跑的是 dev/test profile，未覆盖 release 行为。
  - 代码审阅未发现当前生产路径上可达的 panic（无 `unwrap`/`expect`/越界索引进入 JNI 路径；`hex::decode_to_slice` 检查长度；`SeedPayload::decode` 有长度检查；`derive_eth_account` 对 index/seed 返回 `Result`）；因此当前是“声明/防御失效”而非已证明可触发的崩溃。
- 修复：
  1. 为 Android 构建使用 unwind：例如在 `Cargo.toml` 设置 `[profile.release] panic = "unwind"`（并评估二进制体积/行为），或为 `wallet-jni` 定义单独的 `[profile.android-release]`（`panic = "unwind"`）并在 CI 使用 `--profile android-release`；或者
  2. 保留 abort 但删除“panic 被捕获/不跨边界 unwind”的声明，把验证清单改为“无 panic 路径 + abort 可接受（prototype）”，并增加 release-profile 的 JNI 边界测试（或在 CI 用 `--release` 跑触发错误输入的 host 测试）。

### NB-2（Medium）PIN 失败退避只保存在 ViewModel，进程死亡/强制停止即清零，可无限重试

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:142-143`（`failedUnlocks`、`backoffUntil` 仅内存状态）、`544-617`（退避计算与 `failedUnlocks += 1`）、`579-597`（成功清零）、`650-663`（`lock()` 清零）。
- 证据：
  - `failedUnlocks`/`backoffUntil` 无持久化；`onCleared()`（`WalletAppState.kt:158-162`）不保存；进程被系统回收或用户“强制停止”后重启，二者回到 `0`。
  - 工作树更新后 `lock()`（`WalletAppState.kt:696-710`）不再清零 `failedUnlocks`/`backoffUntil`（防止 Home/手动锁定绕过退避）；旋转仍由 ViewModel 保留（**旋转不是绕过**）；普通切后台（`onBackground` → `lock()`）也保留。但 `onCleared()`/进程死亡仍然丢失计数；且工作树引入的 stale 结果丢弃使后台取消的失败解锁不计数（见 NB-10）。
  - 每次猜测成本为 Argon2id(m=131072,t=3,p=1) + AES-GCM，8 位数字 PIN 空间 10^8；即使无退避，在线暴力成本很高，故列为非阻断纵深防御问题，但与“real timed backoff”及 UI 文案不完全一致。
- 修复：
  - 在 `noBackupFilesDir` 放一个非秘密的小文件（如 `kp-wallet-guard.json`，仅 `failedUnlocks` + `backoffUntil` 单调截止时间，原子写 + dir fsync）或使用独立安全存储；`start()`/`attemptUnlock()` 读取并合并，重启后仍保持剩余退避；或由原生层/Keystore 提供限速。至少应在 README “已知限制”中明确“进程重启重置退避”。

### NB-3（Medium）`k_tee` 以十六进制 `String` 传给 JNI，Kotlin 堆上存在不可清零副本

- 位置：
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:461-477`：`val kTee = ByteArray(32)`；`val kTeeHex = hex(kTee)` 后传入 `NativeBridge.sealWallet(..., kTeeHex, ...)`
  - `signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:490`、`572`：`NativeBridge.unlockWallet(..., kTeeHex / hex(kTee), 0)`
  - `signer/android/app/src/main/java/com/kpwallet/signer/core/NativeBridge.kt:111-140`、`core/NativeCore.kt:35-47`：JNI 参数为 `String`
  - 对照声明：`signer/android/README.md:24`（“plaintext byte arrays are `fill(0)`-ed after use”）、`docs/verification/phase-0-android-signer-1.md:55`（“`k_tee` 明文只在解锁瞬间存在于 ByteArray，JNI 调用后 `fill(0)`”）
- 证据：`hex(kTee)` 创建不可变 `String`（32 字节密钥的 64 字符十六进制副本），`kTee.fill(0)` 只清除原 `ByteArray`，`kTeeHex` 仍在 Kotlin 堆上直到 GC，且 JNI 侧 `read_java_string` 又构造 `Zeroizing<String>` 副本（后者会清零，但 Java 传入的 String 不会）；`sealWallet` 验证路径还保留同一 `kTeeHex` 跨两次 JNI 调用。`README` 的“Known implementation limitations”只提到 PIN/助记词 `String`，未覆盖 `k_tee` 十六进制。
- 修复：
  - 将 JNI 契约改为 `jbyteArray`（Kotlin `ByteArray`）传 `k_tee`（或 `CharArray` 传 PIN/助记词），Rust 侧用 `JByteArray` 读取到 `Zeroizing<[u8;32]>` 并在 `finally` 清零；在过渡期至少把 `k_tee` hex String 写入已知限制，并避免在 `sealWallet` 后保留引用。长期按 `signer-implementation.md §11.2` 避免托管堆复制因子材料。

### NB-4（Low）恢复助记词使用系统 IME 与可复制文本框；无禁用建议/联想/个性化学习配置

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/ui/OnboardingScreens.kt:357-367`（`OutlinedTextField` 默认 `KeyboardOptions`；无 `autoCorrectEnabled=false`、无 `KeyboardType.Password`/`Ascii`、无剪贴板限制）。
- 证据：系统输入法（第三方键盘）可见用户输入的 24 词助记词，且字段默认允许选择/复制；`signer-ui.md §6.4` 规定“禁止通过剪贴板传递助记词、私钥、支付 PIN”，`signer-implementation.md §11.2` 要求 PIN 不进入输入法历史。当前仅支付 PIN 使用自绘键盘；恢复助记词是例外。
- 修复：至少设置 `KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false)` 并禁用个性化学习（Android 平台 `IME_FLAG_NO_PERSONALIZED_LEARNING` / 自定义输入视图），关闭该字段的复制/分享菜单（或提供粘贴-only/受控输入）；或在原型范围说明中明确恢复输入经过系统 IME 并建议只在可信输入法设备上使用。非阻断：PIN 键盘符合要求，助记词恢复需要输入，设计文档未明确要求自绘恢复键盘。

### NB-5（Low/Medium）创建 Mode A 密钥前未校验设备是否设置安全锁屏

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:454-466`；`vault/KeystoreVault.kt:104-128`（`ensureKey` 直接生成/复用密钥）。
- 证据：`signer-implementation.md §3.2` 要求“设备未设置安全锁屏时，Mode A 拒绝启用”；实现未调用 `KeyguardManager.isDeviceSecure`；`setUnlockedDeviceRequired(true)`（`KeystoreVault.kt:91`）在没有锁屏的设备上不能提供设备凭证约束。该缺口与 D19 已披露的“无 DEVICE_CREDENTIAL / CryptoObject / attestation”同属原型边界，但 README/UI 未明确“无锁屏设备仍可创建”。
- 修复：在 `setupWalletWithPin` 的 `ensureKey` 前检查 `KeyguardManager.isDeviceSecure`（API 23+），不满足则拒绝创建并提示先设置安全锁屏；或把此限制加入原型边界披露。

### NB-6（Low）删除钱包忽略文件删除结果，UI 可能虚报“已清除”

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/vault/VaultStore.kt:67-72`（`File.delete()` 返回值被忽略，`delete()` 无返回值）；`signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:668-696`（仅依据 `keyDeleted` 决定“本地信封与 alias 已清除”）。
- 证据：若信封文件删除失败（权限/文件系统异常），`VaultStore.delete` 不报告，UI 在 `keyDeleted == true` 时仍显示“本地信封与 Keystore alias 已清除”；另外先删 key 后删文件，文件残留时虽已无密钥可解，但状态显示不准确。
- 修复：`delete()` 返回 Boolean 并验证 `!File(dir, FILE_NAME).exists()`（以及 `.tmp`）；先删除信封并确认（或至少汇总两者实际结果），UI 按实际状态分别提示；失败时重试/提示恢复。

### NB-7（Low）信封读取无 64 KiB 上限，且部分磁盘/JSON 处理在主线程

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/vault/VaultStore.kt:30-33`（`readText` 无大小检查）；`crates/wallet-core/src/envelope.rs:38`（Rust 上限 `MAX_ENVELOPE_JSON_BYTES = 64 * 1024`）；`WalletAppState.kt:228-...`（`loadExistingOrOnboarding` 在主线程调用 `VaultStore.read` / `parseMetaOrNull`）、`650-655`（`lock()` 在主线程回退读盘/解析）。
- 证据：`VaultStore.read` 使用 `File.readText` 一次性读入；`parseMetaOrNull`（`WalletAppState.kt:206-226`）在原生 `from_json_str` 的 64 KiB 校验之前解析本地文件。若本地信封被损坏或被本机其它进程/用户写入超大内容，Kotlin 侧可能先分配大字符串/JSON 对象导致 OOM/卡顿；`lock()` 的磁盘读与 JSON 解析在主线程也属严格模式下的阻塞点。
- 修复：`read` 先检查 `length() <= 64*1024`（可加一点容差或直接拒绝并提示 `INVALID_ENVELOPE`），按字节读取；把 `loadExistingOrOnboarding`/`lock()` 的磁盘与 JSON 解析移到 `ioExecutor`，主线程只接收结果。

### NB-8（Low）API 28–30 已有 alias 的安全等级按“请求等级”推断，可能把 TEE 标为 strongbox

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/vault/KeystoreVault.kt:107-113`（`info.securityLevel` 非 `"strongbox"`/`"tee"` 时回退 `requestedSecurityLevel(context)`）；`KeystoreVault.kt:219-223`（API < 31 固定 `"unknown(api<31)"`）。
- 证据：API 28–30 的 `KeyInfo.getSecurityLevel()` 不可用（API 31+ 才可用）；`requestedSecurityLevel()` 返回设备是否声明 `FEATURE_STRONGBOX_KEYSTORE`（`KeystoreVault.kt:68-73`）。若设备声明 StrongBox、首次生成 StrongBox 失败降级为 TEE，之后重建/恢复流程调用 `ensureKey` 时 `describeKey` 返回 `unknown(api<31)`，会回退为 `"strongbox"` 写入新信封的 `factors.tee.securityLevel`。AAD 绑定该字段，故不构成密码学降级，但元数据/诊断不诚实（诊断页实际仍显示 `unknown(api<31)`）。
- 修复：在密钥生成时持久化真实等级（旁路元数据文件/诊断存储，不需秘密），已有 alias 若无法判定则返回 `"unknown"` 而不是 `requestedSecurityLevel`；或限定“strongbox”仅在 `Build.VERSION.SDK_INT >= 31` 且 `KeyInfo.securityLevel == SECURITY_LEVEL_STRONGBOX` 时写入。补充：`securityLevelName` 对 `0/1/2` 的映射已核对正确（`SECURITY_LEVEL_SOFTWARE=0`, `TRUSTED_ENVIRONMENT=1`, `STRONGBOX=2`）。

### NB-9（Low）CI/构建供应链固定强度不足（非阻断）

- 位置：`.github/workflows/ci.yml:190-214`（`actions/checkout@v4` / `actions/setup-java@v4` / `Swatinem/rust-cache@v2` / `gradle/actions/setup-gradle@v4` 等按 tag，未按 commit SHA；`cargo install cargo-ndk --locked` 未带 `--version`）；`signer/android/gradle/wrapper/gradle-wrapper.properties`（distributionUrl 无 `distributionSha256Sum`）。
- 证据：`android` job 无 secrets、workflow `permissions: contents: read`、`persist-credentials: false`（安全面通过）；但构建时 `cargo install cargo-ndk` 解析 crates.io 最新版本，action 主版本 tag 可被上游移动，Gradle 下载未校验固定哈希；`cargo ndk ... build --release` 也未显式 `--locked`（虽 `Cargo.lock` 已跟踪且 lockfile job 校验）。
- 修复：将 action 固定到 commit SHA；`cargo install cargo-ndk --version <pinned> --locked`；在 `gradle-wrapper.properties` 加 `distributionSha256Sum` 或使用 wrapper + 校验；为 Gradle/Maven 依赖补充漏洞/校验扫描（`cargo-deny` 只覆盖 Rust）；`cargo ndk ... build --release --locked`。

### NB-10（Medium，工作树修复引入）丢弃 stale 解锁结果时未累计 `AEAD_FAILED`，可通过切后台绕过失败退避计数

- 位置：`signer/android/app/src/main/java/com/kpwallet/signer/WalletAppState.kt:169-193`（`runIo` epoch 不一致时直接 `return@post`，不调用 `onDone(result)`）；`WalletAppState.kt:590-691`（`attemptUnlock`；失败计数在 `onFailure` 的 `"AEAD_FAILED"` 分支，`644-663`）。
- 证据：工作树修复后，解锁进行中切后台会使 `inputEpoch` 变化；Argon2id 完成后 `runIo` 丢弃结果，`attemptUnlock` 的 `onFailure` 不执行，`failedUnlocks` 不增加、`backoffUntil` 不设置。攻击者/用户可在每次输入错误 PIN 并点解锁后立即按 Home（Argon2id 窗口通常足够长），返回后重复；即使连续超过 3 次失败也永远不会进入 30–300 秒退避。成功解锁被丢弃是正确的，但 **失败结果中的 AEAD_FAILED 计数** 不应随结果一起丢弃。
- 影响：削弱 3 次失败退避（8 位 PIN + Argon2id 仍使实际暴力成本很高，故列为非阻断；但与 `lock()` 保留退避的修复意图相反）。
- 修复：为 `runIo` 增加 `onStale`/失败记账回调，或在 `runIo` 的 stale 分支中检查 `result.exceptionOrNull()` 是否为 `NativeFail("AEAD_FAILED")` 并调用统一的 `registerFailedUnlock()`（仅更新 `failedUnlocks`/`backoffUntil`，不把解锁结果或 `addressEip55` 带入前台）；也可让 `attemptUnlock` 在 block 返回前将 `AEAD_FAILED` 作为结果值而非异常，使 stale 分支可计数。补充测试：错误 PIN → 立即切后台 → 等待完成 → 返回，重复 3 次后必须出现退避。

---

## 3. 一致性矩阵（对照 D19 / signer-ui / signer-implementation / 验证清单）

| 检查项 | 结果 | 证据 / 说明 |
|---|---|---|
| merged manifest 零权限（尤其无 INTERNET） | **Pass** | `aapt2 dump permissions` 无 permission；manifest 无 `<uses-permission>`；`aapt2 dump badging` 无 `uses-permission` |
| 仅 launcher `MainActivity` 导出；无 provider/receiver/service | **Pass** | APK xmltree：唯一 `activity` `com.kpwallet.signer.MainActivity`，`exported=true`，仅 MAIN/LAUNCHER；无其它组件；`androidx.startup.InitializationProvider` / `profileinstaller.ProfileInstallReceiver` 已通过 `tools:node=remove` 移除 |
| `allowBackup=false` / `fullBackupContent=false` / `usesCleartextTraffic=false` | **Pass** | APK manifest 属性均为 `false`；信封写入 `context.noBackupFilesDir`（`VaultStore.kt:14,30-39`） |
| `FLAG_SECURE` 在 `setContent` 前；hide overlay API31+；recents API33+；触控 obscured 过滤 | **Pass（代码）/ 未真机** | `MainActivity.kt:20-47,57-68`；`setRecentsScreenshotEnabled(false)` 在 `TIRAMISU` 分支；`filterTouchesWhenObscured` 设在 content 子视图与 decorView；运行时效果未真机验证 |
| 无 WebView / analytics / SharedPreferences / 剪贴板 / 日志泄漏 | **Pass（源码/权限）** | 源码搜索无 `Log.*`/`println`/`SharedPreferences`/`setPrimaryClip`/WebView 使用；APK 无 INTERNET 权限，无 analytics SDK 依赖；`androidx.webkit`/WebView 字符串仅为传递依赖类引用，应用不实例化 |
| Keystore AES-256-GCM 包装 `iv‖ct‖tag` / AAD / 随机 IV / StrongBox 回退 / `setUnlockedDeviceRequired(true)` | **Pass，带 NB-3/5/8** | `KeystoreVault.kt:76-203`；`setRandomizedEncryptionRequired(true)`（`87`）、`setUnlockedDeviceRequired(true)`（`91`）、`setUserAuthenticationRequired(false)`（`90`，原型披露）；wrap 使用 `cipher.iv` 12B + `doFinal`，AAD `"kp-wallet/tee-wrap/v1"`；unwrap 使用 `GCMParameterSpec(128, iv)` + 同 AAD，长度检查；`KeyPermanentlyInvalidatedException`/`UnrecoverableKeyException` → `KEY_UNAVAILABLE`；alias 缺失不重新生成 |
| 原型认证缺口诚实披露（无 DEVICE_CREDENTIAL / CryptoObject / attestation / auth-per-use） | **Pass（披露充分）** | README §1/§2/§7、D19、`KeystoreVault.kt:49-56`、诊断页 `WalletScreens.kt:176-183`、Onboarding 原型范围、Home 徽标均有明示；但“后台锁屏”表述与 B-1 不符，`k_tee` 内存表述与 NB-3 不符 |
| 信封原子写入 + fd.sync + rename + 目录 fsync + 无 SharedPreferences/external | **Pass，带 NB-6/7** | `VaultStore.kt:35-72`：临时文件 → `out.flush()` → `out.fd.sync()` → `Files.move(ATOMIC_MOVE, REPLACE_EXISTING)`，回退 `renameTo` → `syncDir()`（`Os.open`/`Os.fsync`）；写入失败删除 tmp 并返回 false；无 SharedPreferences/外部存储 |
| PIN 自绘键盘、≥8 位、两次确认、不走 IME | **Pass** | `OnboardingScreens.kt:71-80,400-500`（`PinKeypad`，仅数字，8–16 位，两次输入比较；`Components.kt:260-...` 自绘键盘）；解锁 `UnlockScreen.kt:115-151` 同样自绘键盘 |
| PIN 退避（3 次失败后 30/60/120/240/300s） | **Partial（NB-2/NB-10）** | `WalletAppState.kt:592-663`（原 `601-617`）实现指数退避；工作树 `lock()` 不再清零退避（`696-710`），旋转由 ViewModel 保留；仅内存状态，进程死亡重置（NB-2）；工作树 stale 丢弃不累计 `AEAD_FAILED`（NB-10） |
| 助记词 24 词、默认遮蔽、按住显示/松开隐藏、无复制/分享 | **Pass** | `OnboardingScreens.kt:129-215`（`revealed` 默认 false，`onPress`/`tryAwaitRelease` finally 隐藏；无剪贴板/分享 API）；`MnemonicScreen` 显示遮蔽为 `••••••` |
| 备份确认 3 个随机位置、4 选 1、全对才可继续 | **Pass** | `WalletAppState.kt:358-411`（洗牌选 3 个位置；正确项 + 3 个干扰项）；`OnboardingScreens.kt:245-330`（选错清空该题并报错；`answered==3` 才启用按钮） |
| 恢复：输入 24 词、归一化、BIP39 校验拒绝非法词/校验和/词数 | **Pass（NB-4 IME）** | `OnboardingScreens.kt:335-394` + `NativeBridge.normalizeMnemonic`/`validateMnemonic`；`WalletAppState.kt:386-438`（先判 24 词，再调 Rust `validateMnemonic`；拒绝则提示）；Rust 测试覆盖错误词数/校验和/词 |
| 生命周期 `onStop` 锁屏/清除解锁与 onboarding 状态 | **Pass（工作树修复；c62e879 为 Fail/B-1）** | c62e879：`WalletAppState.kt:276-291` + `MainActivity.kt:71-77` 的 `busy` 早退（B-1）。工作树：`WalletAppState.kt:169-205,301-337,696-710` + `MainActivity.kt:71-76` 的 epoch/backgrounded/onForeground 修复已复核（尚未提交/新 CI）；运行时需真机复测 |
| JNI 符号/签名与 `NativeCore.kt` 一致 | **Pass** | APK 三个 ABI `libwallet_jni.so` 的 `nm -D --defined-only` 均恰好 6 个符号：`Java_com_kpwallet_signer_core_NativeCore_{selfTest,generateMnemonic,validateMnemonic,deriveAccount,sealWallet,unlockWallet}`；参数类型/返回类型与 `NativeCore.kt` 逐项核对一致（含 `sealWallet` 8 个 String + Long、`unlockWallet` 3 String + Int） |
| JNI 空指针/非法 UTF-8/CESU-8 处理 | **Pass（NB-1 panic 除外）** | `lib.rs:493-503` 先查 `as_raw().is_null()`，`get_string` 后 `cesu8::from_java_cesu8`；失败 → `None` → `BAD_INPUT` / `false`；`jni` 0.21 `get_string` 返回 Modified UTF-8，显式转换正确（未重复解码）；`jni_json` 错误返回 null 时 Kotlin `parseEnvelopeResult` 捕获为 `MALFORMED_RESULT` |
| JNI panic 不跨边界 / 返回错误 JSON | **Pass（工作树 android-release unwind；旧 APK 为 Fail）** | c62e879：`guarded_jstring`/`validateMnemonic` 使用 `catch_unwind`，但 release `panic="abort"`（NB-1）。工作树：`Cargo.toml:23-27` + `ci.yml:220` 使用 `android-release`（panic unwind）；`cargo check --profile android-release -p wallet-jni` 通过；待新 CI APK 的 `strings` 确认无 `panic_abort` |
| 不返回 seed/私钥给 Kotlin | **Pass** | `generateMnemonic` 返回助记词（所需）；`seal_wallet` 仅返回 envelope JSON；`unlock_wallet` 返回 `index/address/addressEip55/path`；`derive_account` 仅地址/路径；无 seed/private key 字段（`lib.rs` 响应结构 328-472） |
| Rust：Argon2id(m=131072,t=3,p=1)、AES-256-GCM、AAD 绑定 header、地址/路径一致性校验 | **Pass** | `seal_wallet` `Argon2Params::new(131_072,3,1)`；`SeedPayload::new(&seed[..], None)`（passphrase 已在 `mnemonic_to_seed_24` 折叠）；`unlock_wallet` 比较 `account.path` 与 `envelope.meta.path`、`derived address` 与 `meta.address`，不一致 → `ACCOUNT_MISMATCH`；`wallet-core` `envelope.rs` AAD 为 deterministic CBOR 覆盖 v/walletId/mode/kdf/factors/meta/aead.alg/nonce（含 wrappedKtee）；测试 `bridge.rs` 覆盖 wrong pin、wrong k_tee、篡改 ciphertext、wrong address/path/index |
| `walletId` / salt 随机性 | **Pass** | `seal_wallet` 用 `getrandom` 生成 48 字节，拆为 walletId 16 / salt_pin 16 / salt_kek 16（`lib.rs:379-390`）；忽略 Kotlin 传入 walletId（防调用方控制）；`k_tee` 由 Kotlin `SecureRandom` 32 字节 + Keystore wrap；`walletId` 在 Rust 侧随机，符合 D19 |
| 固定错误码 `INVALID_ENVELOPE` / `AEAD_FAILED` / `ACCOUNT_MISMATCH` / `INVALID_PIN` / `BAD_INPUT` / `INTERNAL_ERROR` | **Pass** | `lib.rs:31-42` 定义；`error_json` 静态 code；测试覆盖；Kotlin 映射消息不包含 PIN/助记词/seed |
| 信封 64 字节 seed / passphrase 折叠 | **Pass** | `mnemonic_to_seed_24(mnemonic, passphrase)` 返回 64B `Zeroizing`；`SeedPayload::new(&seed[..], None)`；`unlock_seed` 检查 payload；`README` 与 D19 一致 |
| 自动备份 / D2D | **Pass（noBackupFilesDir）** | `allowBackup=false`/`fullBackupContent=false`；文件在 `noBackupFilesDir`（文档明确始终排除备份）；未设置 `dataExtractionRules`，但信封目录不参与备份/D2D；Keystore 密钥不随备份迁移 |
| 依赖/行动供应链 | **Partial（NB-9）** | Rust `Cargo.lock` 已跟踪，`cargo-deny` 通过；Android 依赖版本固定（Compose BOM 2024.12.01 / core-ktx 1.15.0 / activity-compose 1.9.3 / lifecycle 2.8.7 / AGP 8.7.3 / Kotlin 2.0.21 / Gradle 8.10.2）；未做 Maven CVE 扫描；CI action 未按 SHA、`cargo-ndk` 版本未固定 |
| CI job 安全（无 secrets、只读 token、artifact、checkout 安全） | **Pass（带 NB-9）** | `.github/workflows/ci.yml:1-30`：`permissions: contents: read`；无 `secrets.*`；`actions/checkout@v4` 均 `persist-credentials: false`；`android` job artifact `kp-wallet-signer-debug-apk`，retention 14 天；未使用 `pull_request_target`；PR fork 只读 token |
| 披露准确性（原型边界、不宣称完整 Mode A） | **Partial（NB-3/5/8；B-1 工作树已修）** | 原型缺口在 README/UI/诊断/D19 多处明示，整体诚实；c62e879 的“进入后台即锁屏/清除解锁”与 B-1 不符（工作树已修）；“k_tee 明文只在 ByteArray”与 NB-3 不符；无锁屏检查（NB-5）/API<31 等级推断（NB-8）可能使边界或元数据不符实际 |

---

## 4. CI / APK 证据

### 4.1 CI / PR 检查

- `gh pr view 11`：`state=OPEN`，`headRefName=feat/phase0-android-signer`，`headRefOid=c62e87947631a32d277505cadb2763df1f632b44`，`mergeable=MERGEABLE`。
- `gh pr checks 11`：
  - `android` pass（run `50186618061`，job `154772910685`）
  - `clippy` pass、`fmt` pass、`lockfile` pass、`schema` pass、`supply-chain` pass、`test` pass；`sbom` skipping（按 workflow 条件）
- `gh run view 50186618061`：`status=completed`，`conclusion=success`，`headSha=c62e879...`；`android` 与全部检查 job 成功。
- **注**：以上 CI 结果对应 `c62e879`（工作树修复前）。工作树 delta 尚未 commit，尚无新 run；合并前需重新运行 CI 并确认 `android` 及全部门禁在新 commit 上通过。

### 4.2 独立 Rust 门禁

执行环境：

```bash
export RUSTUP_HOME=/tmp/rustup CARGO_HOME=/tmp/cargo RUSTUP_TOOLCHAIN=stable
export CARGO_TARGET_DIR=/tmp/kp-review3 PATH=/tmp/cargo/bin:$PATH
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
/tmp/cd/cargo-deny check advisories bans licenses sources
```

结果：

- `cargo test --workspace --all-targets`：`wallet-cbor` 23 passed；`wallet-chain` 33 passed；`wallet-core` 44 passed + `tests/vectors.rs` 3 passed；`wallet-jni` lib 0 + `tests/bridge.rs` 8 passed；`wallet-protocol` 25 passed + `tests/vectors.rs` 6 passed；**合计 142 passed / 0 failed**，退出码 0。
- `cargo clippy ... -D warnings`：退出码 0。
- `cargo fmt --all -- --check`：退出码 0。
- `cargo-deny`：`advisories ok, bans ok, licenses ok, sources ok`；退出码 0（仅有 duplicate crate 与未命中 license allowance 的 warning）。
- **工作树复跑（2026-12-18）**：在 lead 的 B-1 修复后复跑 `cargo test --workspace --all-targets` 仍为 **142 passed / 0 failed**；`cargo check --profile android-release -p wallet-jni` 退出码 0（验证新增 `[profile.android-release]`）。工作树未提交，未重跑 CI。

### 4.3 APK artifact 检查

下载：

```bash
gh run download 50186618061 -n kp-wallet-signer-debug-apk -D /tmp/kp-review-apk
```

- 产物：`/tmp/kp-review-apk/app-debug.apk`
- 大小：25,548,938 bytes；SHA-256：`9762e935ab6421130f76b55021d377e4f2a1ebe7fd61d9ab24bbafb6c5aac55f`
- `aapt2 dump badging`：
  - `package: name='com.kpwallet.signer' versionCode='1' versionName='0.1.0-prototype' compileSdkVersion='35'`
  - `minSdkVersion:'28'`、`targetSdkVersion:'35'`
  - `application-debuggable`
  - `native-code: 'arm64-v8a' 'armeabi-v7a' 'x86_64'`
  - 无 `uses-permission` 条目（`grep -c` = 0）
- `aapt2 dump permissions`：仅输出 `package: com.kpwallet.signer`，无任何权限。
- `aapt2 dump xmltree --file AndroidManifest.xml`：
  - `<application>`：`allowBackup=false`、`fullBackupContent=false`、`usesCleartextTraffic=false`、`extractNativeLibs=false`、`debuggable=true`、`enableOnBackInvokedCallback=true`
  - 唯一组件：`activity com.kpwallet.signer.MainActivity`，`exported=true`，`launchMode=1`，`screenOrientation=1`，intent-filter 仅 `MAIN` / `LAUNCHER`
  - 无 `<uses-permission>` / `<permission>` / `<service>` / `<receiver>` / `<provider>` / `<activity-alias>`
- ZIP 内容（关键项）：
  - `lib/arm64-v8a/libwallet_jni.so` 977,936 B（Stored）
  - `lib/armeabi-v7a/libwallet_jni.so` 754,456 B（Stored）
  - `lib/x86_64/libwallet_jni.so` 1,132,504 B（Stored）
  - 每 ABI 另有 `libandroidx.graphics.path.so`（Compose 运行时，Stored）
  - 7 个 `classes*.dex`；无 `assets/`
- JNI 符号（`nm -D --defined-only`，三个 ABI 一致，均恰好 6 个）：

```
Java_com_kpwallet_signer_core_NativeCore_deriveAccount
Java_com_kpwallet_signer_core_NativeCore_generateMnemonic
Java_com_kpwallet_signer_core_NativeCore_sealWallet
Java_com_kpwallet_signer_core_NativeCore_selfTest
Java_com_kpwallet_signer_core_NativeCore_unlockWallet
Java_com_kpwallet_signer_core_NativeCore_validateMnemonic
```

- ELF：`aarch64` ELF64 DYN / `ARM` ELF32 DYN / `x86-64` ELF64 DYN；stripped；`NEEDED` 仅 `libc.so`、`libdl.so`；`GNU_STACK` 为 `RW`（非可执行栈）；含 `GNU_RELRO`；未发现 `TEXTREL`。
- 签名/对齐：
  - `apksigner verify --verbose --print-certs`：Verifies；v2 scheme true；v1/v3/v3.1/v4 false；唯一 signer `C=US, O=Android, CN=Android Debug`，cert SHA-256 `0feb897e25b0fc157ac721e67f59d4e8af3d25ef77f1b3c9a561dc057531b3d5`（debug 证书，仅原型 artifact）。
  - `zipalign -c -v 4 app-debug.apk`：Verification successful。
- 备注：APK 为 `application-debuggable=true` 的 debug 构建；README/D19 已明确仅作 Phase 0 原型验证，不用于真实资产。未发现测试用 fake/stub `.so` 被当作生产 so；CI 从 `crates/wallet-jni` 交叉编译并打包。
- **这份 artifact 是 `c62e879`（修复前）构建的**：`libwallet_jni.so` 含 `panic_abort` 运行时，对应 NB-1；工作树改为 `android-release`（unwind）后必须重新构建并下载新 artifact 抽检（`strings lib/*/libwallet_jni.so | grep -c panic_abort` 应为 0；符号仍为 6 个；manifest 仍为零权限）。本次尚未拿到新 APK。

### 4.4 工作树 delta 复核（未提交）

变更文件（`git diff --stat`）：`Cargo.toml`（+6：`profile.android-release`，`panic="unwind"`）、`.github/workflows/ci.yml`（`--profile android-release`）、`docs/ci.md`（同步说明）、`signer/android/README.md`（补充 JNI panic profile 说明）、`MainActivity.kt`（`onStart()` → `appState.onForeground()`；`onStop()` 注释）、`WalletAppState.kt`（`backgrounded`、`inputEpoch` epoch 检查、`resyncLockedStateFromDisk`、`onBackground`/`onForeground`、`lock()` 保留退避）。

- 本地验证：`cargo check --profile android-release -p wallet-jni` 退出码 0；`cargo test --workspace --all-targets` 142 passed / 0 failed。
- 逻辑复核：B-1 场景（解锁/创建/恢复/诊断/删除 `busy` 时切后台）均不再把 stale 结果送到前台；`onBackground` 对所有屏幕处理后返回前台必须经 `Unlock`/`Onboarding`；`lock()` 保留 `failedUnlocks`/`backoffUntil`。
- 新增发现：NB-10（stale 解锁结果丢弃不累计 `AEAD_FAILED`）。
- 未验证：工作树未 commit；未运行新 CI；未构建/下载新 APK；Gradle 本地构建由 lead 报告成功（复核人未独立重跑）；真机运行时仍全未验证。

---

## 5. 未验证项（NOT verified）

以下项目本次未执行，不能视为通过：

1. **真机 / 模拟器运行时 UI**：安装、启动、Onboarding、助记词显示/按住隐藏、3 词备份确认、自绘 PIN 键盘、解锁、删除、诊断页渲染、ANR/崩溃、logcat 无秘密输出；`FLAG_SECURE` 对截屏/录屏/最近任务的实际拦截效果；`setHideOverlayWindows` / `setRecentsScreenshotEnabled` / `filterTouchesWhenObscured` 的厂商 ROM 行为。
2. **真实 Android Keystore 行为**：StrongBox 可用/不可用回退、`setIsStrongBoxBacked(true)` 在目标机型的行为、`setUnlockedDeviceRequired(true)`、`KeyInfo.securityLevel` 在 API 28–30 与 31+ 的实际值、锁屏变更/生物识别变更导致的 KeyPermanentlyInvalidatedException、卸载重装/签名变更后的 key loss 处理、真实 `k_tee` wrap/unwrap。
3. **DEVICE_CREDENTIAL / BiometricPrompt / CryptoObject / Key Attestation / auth-per-use**：按 D19 范围未实现（原型缺口），本次未测试。
4. **签名端主流程**：二维码扫描、相机、请求解析、交易审核/风险展示、EIP-1559/EIP-712 签名、签名结果回传、二维码展示收款地址；YubiKey Mode B / NFC / PIV / BLE / Local Transport / 恢复迁移；按 A1 范围未实现，未验证。
5. **进程死亡/后台杀进程的真实行为**：`onSaveInstanceState`/ViewModel 重建、Activity 重建、进程被杀后 `start()` 是否回到 Unlock/Onboarding；仅在代码层分析（并发现 B-1/NB-2），未真机执行。
6. **内存清除/GC 实际效果**：Kotlin `String`、`ByteArray` 清零、Rust `Zeroizing` 在 ART/JNI 边界的实际生命周期与 dump 状态；未做内存 dump/堆分析。
7. **自动备份 / D2D 真机**：`adb backup`/Google 备份/D2D 传输行为未实测；`dataExtractionRules` 未配置（信封目录 `noBackupFilesDir` 理论排除）。
8. **Gradle 侧依赖 CVE 扫描**：未对 Maven/Gradle 依赖跑漏洞库扫描/许可证审计；仅确认版本锁定与 README 所列坐标；Rust 侧仅 `cargo-deny` 通过。
9. **本地 Gradle 重新构建/可复现性**：未在本地执行 `gradle assembleDebug` 重建（CI 已产出 APK 并完成上述静态检查）；APK 构建可复现性未验证。
10. **硬件/系统完整性**：root/越狱/模拟器检测、attestation、内核/驱动级攻击、侧信道、故障注入、真实设备上的 Keystore/StrongBox 物理安全。
11. **工作树 delta 的提交版/新 CI/新 APK**：未提交 commit；未运行新 CI；未构建/下载验证 `android-release` unwind 的新 APK；`resyncLockedStateFromDisk`/`onForeground` 真机生命周期时序未实测。

---

## 6. 复核范围与方法

- 基线：`git diff 7e81ecd..c62e879`（41 files, +5426/-8）；重点审阅 `signer/android/**`、`crates/wallet-jni/**`、`.github/workflows/ci.yml`（android job）、`docs/verification/phase-0-android-signer-1.md`、`docs/decisions/phase-0-freeze.md` D19、`signer/docs/signer-ui.md` §3/4/6/9、`signer/docs/signer-implementation.md` §3.1/3.2/4/6/7/11、`signer/docs/hardware-verification.md`。
- 复核方式：逐文件代码审阅（JNI 边界、Keystore、VaultStore、ViewModel 状态机、Compose UI、CI workflow、Rust envelope/KDF 调用路径）；`cargo test`/`clippy`/`fmt`/`cargo-deny` 独立执行；下载 CI APK 并做 `aapt2`、`unzip`、`nm`、`readelf`、`apksigner`、`zipalign` 检查；对照 `signer/docs` 与 D19/验证清单逐项核对。
- 工作区状态：只读复核；本报告为唯一写入文件（`docs/reviews/phase-0-android-signer-1.md`）；未修改代码/测试/CI/其它文档，未 commit/push。复核期间 lead 在工作树提交了 B-1/NB-1 修复 diff（`WalletAppState.kt`、`MainActivity.kt`、`Cargo.toml`、`.github/workflows/ci.yml`、`docs/ci.md`、`signer/android/README.md`），已按上述 §1 末尾、§4.4 进行 delta 审阅；其余工作树改动不属于本复核人的写入。

---

## 7. 结论

- **对已审 commit `c62e879`：BLOCK** — 阻断项 B-1（`onBackground()` 的 `if (busy) return`）导致切后台后仍可能停留解锁 Home / 保留助记词状态；NB-1（release `panic=abort`）使 JNI panic 捕获声明失效。
- **对当前工作树（未提交）：APPROVE WITH COMMENTS（条件：提交 + 新 CI 全绿 + 新 APK 抽检）** — B-1 修复经代码与逻辑复核通过（`WalletAppState.kt:169-205,301-337,696-710`、`MainActivity.kt:71-85`），NB-1 修复文件已就位且 `cargo check --profile android-release -p wallet-jni` 通过。合并前：
  1. 提交当前工作树改动并推送，等待新 CI run 的 `android` 及全部门禁通过；
  2. 下载新 APK 抽检：manifest 零权限/仅 MainActivity/三 ABI/6 个 JNI 符号/签名/对齐，并确认 `libwallet_jni.so` 不再含 `panic_abort`（unwind 生效）；
  3. 真机验证 `onStop`（含 busy 期间切后台）与 `onStart` 回到锁屏；补 NB-10（stale 失败计数）测试；
  4. 其余非阻断项（NB-2..NB-9）建议合并前或下一增量处理（优先 NB-2、NB-3、NB-5、NB-10）。若不愿在工作树中补 NB-10，至少在其提交说明/后续 backlog 中明确记录该退避计数缺口。

---

## 8. 最终 Addendum — commit `98d3151`（PR #11 HEAD）与 CI run `50190602943`

### 8.1 结论

- **最终裁决（`98d3151`）：APPROVE WITH COMMENTS（无阻断发现）**。
- 已解决：**B-1**（后台锁屏/清理被 `busy` 跳过）、**NB-1**（release panic=abort 使 JNI `catch_unwind` 失效）、**NB-10**（stale 解锁失败未计数）。
- 仍开放（非阻断）：NB-2（进程死亡重置退避）、NB-3（`k_tee` hex String）、NB-4（恢复助记词走系统 IME）、NB-5（未校验安全锁屏）、NB-6（删除结果未校验）、NB-7（信封读取无上限/主线程 IO）、NB-8（API<31 等级推断）、NB-9（CI action/依赖固定强度）。以上不影响本增量合并，但建议按原报告建议在合并前/下一增量处理。
- 本 addendum 仅更新报告；按指示未 commit/push（报告改动为未提交工作区修改）。

### 8.2 `98d3151` 代码 delta 复核

`git diff c62e879..98d3151`：7 files, +419/-30；包括 `Cargo.toml`（`[profile.android-release]` inherit release + `panic="unwind"`）、`.github/workflows/ci.yml`（`cargo ndk ... --profile android-release`）、`docs/ci.md`、`signer/android/README.md`、`MainActivity.kt`（`onStart()` → `onForeground()`）、`WalletAppState.kt`、本报告（作为初始版本被提交）。

- **B-1 修复**：`WalletAppState.kt:301-321` 的 `onBackground()` 不再 `if (busy) return`；`backgrounded=true`，总是 `inputEpoch += 1`，`Home/Diagnostics/Settings/Unlock` 调 `lock()`，onboarding 状态清空后 `loadExistingOrOnboarding()`。`WalletAppState.kt:169-201` `runIo()` 捕获 `epoch = inputEpoch`；完成时若 `epoch != inputEpoch` 则丢弃结果，不调用 `onDone`，前台时 `resyncLockedStateFromDisk()`。`MainActivity.kt:71-76` `onStart()` 调 `appState.onForeground()`（`WalletAppState.kt:324-337`）。`lock()`（`WalletAppState.kt:709-723`）保留 `failedUnlocks`/`backoffUntil`。推演与工作树复核一致：解锁/创建/恢复/诊断/删除在 busy 期间切后台，返回前台为 `Unlock`/`Onboarding`，不会把 stale 成功写成 `Home`/`addressEip55`；`setupWalletWithPin` 的 `writeAtomic` 在 `onDone` 内，stale 时不写信封。
- **NB-10 修复**：`WalletAppState.kt:182-196` 在 stale 分支中，对 `label.startsWith("解锁信封")` 且 `result.exceptionOrNull()` 为 `NativeFail("AEAD_FAILED")` 的结果调用 `recordAeadFailure(showMessage = false)`；`recordAeadFailure`（`WalletAppState.kt:686-705`）统一由 `onFailure`（`showMessage=true`）与 stale 分支（`showMessage=false`）使用，递增 `failedUnlocks` 并设置 `backoffUntil`（≥3 次时 30/60/120/240/300s）。因此错误 PIN 的解锁在 Argon2id 期间被切后台丢弃后仍计入退避。成功结果仍被丢弃，不进入前台。**NB-10 关闭**。（备注：用 label 字符串前缀识别解锁任务是可维护性弱点，当前 label 固定为“解锁信封（Argon2id 计算中）”；未来改 label 时需同步，非安全问题。）

### 8.3 新 CI（`50190602943`，HEAD `98d3151`）

- `gh run view 50190602943 --json status,conclusion,headSha,jobs`：`status=completed`，`conclusion=success`，`headSha=98d31515cd7ffefc4420f80e13ac97dfb295dd3a`。
- jobs：`android` success（job `154786649248`）；`test` success；`clippy` success；`fmt` success；`schema` success；`supply-chain` success；`lockfile` success；`sbom` skipped（条件）。
- `gh pr checks 11`：`android` pass（4m7s）、`clippy` pass、`fmt` pass、`lockfile` pass、`schema` pass、`supply-chain` pass、`test` pass；`sbom` skipping。
- 本地独立 Rust 门禁（工作树修复后复测）：`cargo test --workspace --all-targets` 142 passed / 0 failed；`cargo check --profile android-release -p wallet-jni` 退出码 0；此前 `clippy`/`fmt`/`cargo-deny` 全通过，`98d3151` 未改动 Rust 源（仅新增 profile）。

### 8.4 新 APK artifact（run `50190602943`）

下载：

```bash
gh run download 50190602943 -n kp-wallet-signer-debug-apk -D /tmp/kp-review-apk2
```

- 产物：`/tmp/kp-review-apk2/app-debug.apk`
- 大小：25,634,210 bytes；SHA-256：`acef3411ab9b3ec5463797b357529197660b6282f5b3fce4d00bd70de53f4c19`
- `aapt2 dump badging`：`package=com.kpwallet.signer`，`versionCode=1`，`versionName=0.1.0-prototype`，`minSdkVersion=28`，`targetSdkVersion=35`，`application-debuggable`，`native-code: arm64-v8a armeabi-v7a x86_64`，`launchable-activity: com.kpwallet.signer.MainActivity`；无 `uses-permission`。
- `aapt2 dump permissions`：仅 `package: com.kpwallet.signer`，**0 权限**。
- `aapt2 dump xmltree --file AndroidManifest.xml`：
  - `debuggable=true`、`allowBackup=false`、`fullBackupContent=false`、`usesCleartextTraffic=false`、`extractNativeLibs=false`
  - 唯一组件为 `com.kpwallet.signer.MainActivity`（`exported=true`，仅 MAIN/LAUNCHER）；无 `uses-permission`/`permission`/`service`/`receiver`/`provider`/`activity-alias`。
- 原生库（Stored）：`arm64-v8a/libwallet_jni.so` 1,008,056 B；`armeabi-v7a/libwallet_jni.so` 772,936 B；`x86_64/libwallet_jni.so` 1,168,624 B；每 ABI 另有 `libandroidx.graphics.path.so`。
- JNI 导出：三个 ABI 均恰好 6 个，符号名与 `NativeCore.kt` 完全一致：`deriveAccount` / `generateMnemonic` / `sealWallet` / `selfTest` / `unlockWallet` / `validateMnemonic`。
- ELF：`NEEDED` 仅 `libc.so`、`libdl.so`；`GNU_STACK` 为 `RW`（非可执行栈）；stripped。
- **panic 运行时验证（NB-1）**：
  - 旧 APK（`50186618061`，c62e879）：`strings lib/arm64-v8a/libwallet_jni.so` 含 `/rustc/.../library/panic_abort/src/lib.rs`；`grep -c panic_abort` = 1；不含 `Rust panics must be rethrown`。
  - 新 APK（`50190602943`，98d3151）：三个 ABI 的 `strings` 中 `panic_abort` 路径计数均为 **0**；含 `fatal runtime error: Rust panics must be rethrown, aborting`（unwind 运行时字符串），不含 `panic_abort` crate 路径。确认 `libwallet_jni.so` 由 `android-release`（`panic="unwind"`）构建，`catch_unwind` 在发布产物中生效。
  - 说明：新库仍包含 std 的通用文本 `aborting due to panic at` / `thread panicked while processing panic. aborting`（std 双重 panic/abort 兜底路径），不能据此判断 panic strategy；判定依据为缺少 `panic_abort` crate 路径且存在 unwind 的 `Rust panics must be rethrown`。
- dex 中确认修复已打包：`classes*.dex` 字符串含 `onForeground`、`recordAeadFailure`、`resyncLockedStateFromDisk`。
- 签名/对齐：`apksigner verify --verbose --print-certs` Verifies，v2 scheme true（v1/v3/v3.1/v4 false），唯一 signer `C=US, O=Android, CN=Android Debug`，cert SHA-256 `7d1d3b6d3f0935c7527e84fce38a07ffcae47876d66bb1007e771b7e100b4e66`（新 CI runner 的 debug keystore，与上次 artifact 的 debug 证书不同属预期，非发布证书；仅原型 artifact）；`zipalign -c 4` 退出码 0。
- 未发现新 APK 引入权限/组件/ABI 回退；与旧 APK 相比 size +85,272 B，libwallet_jni.so 增大（unwind 运行时/异常表），符合 `panic=unwind` 预期。

### 8.5 最终未验证项（增量）

除 §5 所列未验证项仍全部有效外，新增/更新：

- 真机 `onStop()` 在 Argon2id 解锁/创建期间切后台、`onStart()` 回到 `Unlock` 的运行时行为（仅代码审阅 + 构造推演，未真机执行）；
- 真机 stale `AEAD_FAILED` 累计退避、连续 3 次后 30s 计时跳转（未真机执行）；
- `98d3151` 的 APK 未做真机安装/启动/截屏/Keystore/StrongBox 测试；仍为 debug 构建；
- 新 APK 的 debug 证书与旧 artifact 不同，不适用于任何生产/真实资产场景（README/D19 已明确原型边界）。

### 8.6 最终裁决

**APPROVE WITH COMMENTS（`98d3151`）**。B-1、NB-1、NB-10 已关闭；无阻断发现。合并前仅需保持：新 CI（已绿）与真机验收清单（`docs/verification/phase-0-android-signer-1.md`）由人工完成；非阻断项 NB-2..NB-9 按计划在合并前或下一增量处理。
