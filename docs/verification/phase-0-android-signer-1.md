# Phase 0 · Android 签名端 Increment A1 — 人工核验门槛

- 状态：等待人工核验（APK 构建成功 + 独立复核后填写结论）
- 分支：`feat/phase0-android-signer` → `main`
- 设计依据：[signer-ui.md](../../signer/docs/signer-ui.md)（§1/§3/§4/§6/§9）、[signer-implementation.md](../../signer/docs/signer-implementation.md)（§3.1/§3.2/§4/§11）
- 交付物：`signer/android` Compose 原型 APK（artifact `kp-wallet-signer-debug-apk`）+ `crates/wallet-jni` Rust JNI 桥

## 1. 本增量范围（Android 签名端第一条可测试纵切）

| 项 | 状态 |
|---|---|
| Android 工程（Kotlin 2.0.21 / AGP 8.7.3 / Compose Material3，Graphite Vault 深色主题） | 本次 |
| 无 INTERNET / 无任何权限；`allowBackup=false`；`FLAG_SECURE`；无 WebView；无遥测 | 本次 |
| Rust JNI：助记词生成/校验、账户派生、信封 seal/unlock、自检向量 | 本次 |
| Keystore 因子：AES-256-GCM 包装随机 `k_tee`；StrongBox 可用则 `setIsStrongBoxBacked(true)`，否则 TEE | 本次（原型） |
| 信封：Mode `tee+pin`、Argon2id(m=131072,t=3,p=1)、AES-256-GCM、AAD 绑定、原子写入 `noBackupFilesDir` | 本次 |
| Onboarding：创建 24 词 / 恢复 24 词 / 备份确认（3 词）/ 自绘支付 PIN 键盘（≥8 位） | 本次 |
| 锁屏解锁（PIN + Keystore 因子）、首页（完整 EIP-55 地址 / 路径 / 离线徽标 / 原型徽标）、诊断页、删除钱包 | 本次 |
| 二维码扫描 / 请求审核 / 签名 / 结果回传 | 下一增量 |
| `DEVICE_CREDENTIAL` + `BiometricPrompt` CryptoObject + Key attestation + auth-per-use | 下一增量 |
| YubiKey Mode B / NFC / BLE / Local Transport / 恢复迁移 | 后续增量 |

> **原型边界（必须在 UI 与 README 明示）**：本 APK 的 Keystore 密钥尚未绑定 `DEVICE_CREDENTIAL`，也未校验 attestation；不能宣称达到完整 Mode A。仅用于 Phase 0 功能/UX 验证，不用于真实资产。

## 2. 核验前置条件

- [ ] PR 全部必需检查绿色，包含 `android` job（原生 .so + Gradle assembleDebug；当前分支保护将加入 `android`）
- [ ] 可下载 artifact `kp-wallet-signer-debug-apk`（`gh run download <RUN_ID> -n kp-wallet-signer-debug-apk -D apk`）
- [ ] Rust 测试通过（含 `wallet-jni` 测试）；`clippy`/`fmt`/`supply-chain` 通过
- [ ] 独立安全复核报告通过（`docs/reviews/phase-0-android-signer-1.md`）

## 3. APK 真机/模拟器核验（人工）

- [ ] 安装 APK 成功（minSdk 28+，arm64-v8a / armeabi-v7a / x86_64）
- [ ] 应用权限为空：`adb shell dumpsys package com.kpwallet.signer | grep -i permission` 无 INTERNET
- [ ] 截屏/录屏被 `FLAG_SECURE` 阻止
- [ ] 创建钱包：显示 24 词；默认遮蔽；确认 3 个随机词后方可继续
- [ ] 设置支付 PIN：自绘数字键盘；少于 8 位拒绝；两次不一致拒绝
- [ ] 创建后进入首页：完整 42 字符 EIP-55 地址（等宽字体）、路径 `m/44'/60'/0'/0/0`、离线徽标、原型边界徽标
- [ ] 杀进程重开：进入解锁页；正确 PIN 解锁；错误 PIN 显示失败且不进入首页（≥3 次退避提示）
- [ ] **后台锁屏回归（B-1）**：输入正确 PIN 点解锁后立刻按 Home，等待 Argon2id 完成（≥10 秒）再返回 → 必须仍在解锁页，不得直接进入首页，无地址显示
- [ ] **后台失败计数（NB-10）**：错误 PIN 提交后立刻按 Home，返回后错误计数仍累计；连续 3 次后出现退避倒计时
- [ ] **后台清理**：助记词显示/确认/PIN 设置/恢复输入期间切后台 → 返回必须回到锁屏或初始页，助记词状态被清除
- [ ] 镜像/卸载重装或 Keystore 密钥丢失：解锁失败并提示恢复，不静默重建信封
- [ ] 恢复流程：输入 24 词（错误校验和/词数被拒绝）；恢复后地址与创建时一致（同一助记词）
- [ ] 诊断页：StrongBox 可用性、Keystore alias/安全等级、native selfTest 结果、权限列表为空、信封存在性
- [ ] 删除钱包：二次确认；删除信封与 Keystore alias；重启回到 Onboarding
- [ ] 无崩溃、无 ANR；原生调用在后台线程，主线程不阻塞
- [ ] 检查 logcat 无 seed/助记词/PIN/k_tee 输出

## 4. 安全核验（代码层）

- [ ] `AndroidManifest.xml` 无 `INTERNET`、无导出组件（仅 launcher Activity）、`allowBackup=false`
- [ ] `FLAG_SECURE` 在主 Activity 的 `setContent` 前设置
- [ ] 信封写入：临时文件 + `fd.sync()` + rename；不写 SharedPreferences / external storage / 剪贴板 / 日志
- [ ] `k_tee` 明文只在解锁瞬间存在于 ByteArray，JNI 调用后 `fill(0)`；`wrappedKtee` 为 Keystore AES-GCM `iv||ciphertext`
- [ ] 助记词只显示一次（创建），无复制/分享；不持久化明文助记词或 seed 到 Kotlin 层
- [ ] 原生层：PIN 经 Argon2id（默认参数）进入 KEK；AAD 绑定信封头；PIN 错误表现为 AEAD 失败
- [ ] 原生层不向 JNI 返回 seed/私钥；解锁只返回地址/路径（统计/显示）
- [ ] JNI 边界：空指针/非法 UTF-8/panic 被捕获，返回错误 JSON，不跨边界 unwind
- [ ] `wallet-jni` 无 `unsafe` 越界；`wallet-core` / `wallet-chain` 既有门禁保持通过

## 5. 人工核验结论

- 核验人：________________
- 日期：________________
- 结论：`[ ] 通过，允许合并` / `[ ] 退回修改（见 PR 评论）`
- 备注：

> 合并前必须由人工核验本清单并在 PR 上 approve；CI 不自动合并。合并后才开始 Android A2（二维码扫描 + 请求审核 + 签名 + DEVICE_CREDENTIAL/attestation）。
