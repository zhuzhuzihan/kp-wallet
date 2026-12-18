# KP Wallet Android Signer (Phone B) — Prototype 0.1

Offline signer prototype for the KP Wallet project. This module is the
Jetpack Compose UI shell and Android Keystore wrapping layer; the
cryptographic core is the Rust crate `crates/wallet-core` / `wallet-chain`
exposed through `crates/wallet-jni` as `libwallet_jni.so`.

Package: `com.kpwallet.signer` · minSdk 28 · target/compileSdk 35 ·
Kotlin 2.0.21 · AGP 8.7.3 · Gradle 8.10.2 · JDK 17 · Compose BOM 2024.12.01 ·
Material 3 (Graphite Vault dark theme, `dynamicColor = false`).

---

## 1. What this increment implements

A vertical slice of Mode A (`tee + pin`) with a single wallet and account
index 0:

| Area | Implemented |
|---|---|
| Onboarding | Create new wallet: `NativeCore.generateMnemonic()` → 24-word display (masked by default, press-and-hold to reveal, no copy/share) → 3-position backup confirmation with 4 options each → payment PIN setup. |
| Restore | 24-word multiline input → normalize → `NativeCore.validateMnemonic()` → reject invalid with a clear message → payment PIN setup. |
| PIN setup | Custom in-app numeric keypad (no system keyboard / IME), min 8 digits (max 16), entered twice, mismatch error; copy states the payment PIN is distinct from the lock-screen password and YubiKey PIN. |
| Keystore factor | AndroidKeyStore AES-256-GCM key alias `kp-wallet-tee-v1`, generated with `setIsStrongBoxBacked(true)` when `PackageManager.FEATURE_STRONGBOX_KEYSTORE` is present (TEE otherwise; TEE fallback if StrongBox reports itself unavailable). Random 32-byte `k_tee` wrapped as `base64(iv ‖ ciphertext ‖ tag)`, stored in the envelope as `factors.tee.wrappedKtee`; plaintext byte arrays are `fill(0)`-ed after use. |
| Envelope | `NativeCore.sealWallet()` builds the envelope; the app verifies it with `NativeCore.unlockWallet()` before writing; saved atomically to `context.noBackupFilesDir/kp-wallet-envelope.json` via temp file → `fd.sync()` → `ATOMIC_MOVE`/`REPLACE_EXISTING` → best-effort directory fsync. |
| Unlock | Custom PIN keypad → Keystore unwrap of `k_tee` → `NativeCore.unlockWallet()` (Argon2id + AEAD + derived-address check inside Rust). Wrong PIN shows an `AEAD_FAILED` message; after 3 consecutive failures a real backoff timer locks the keypad (30 s, 60 s, 120 s, 240 s, capped at 300 s). Missing / invalidated Keystore key fails closed with a restore prompt (the app never silently regenerates a key over an existing envelope). |
| Home | Wallet label, full 42-character EIP-55 address (monospace, never truncated), derivation path, badges: `离线`, `Keystore 包装 + 支付 PIN（原型）`, `备份：已确认（本次会话）` / `备份：未确认（本次会话）`; buttons: 诊断, 设置, 锁定, 删除钱包. No balance, price, chart, token list or dApp entry. |
| Diagnostics | StrongBox feature availability, Keystore alias presence / algorithm / key size / security level (API 31+ `KeyInfo.securityLevel`), requested security level, device + Android SDK, `NativeCore.selfTest()` JSON rendered, `requestedPermissions` list (must be empty), `INTERNET` not requested, envelope file presence + size, refresh button, runtime-hardening summary. |
| Settings | Minimal: about, version, package, scope, "not included in this increment" list, delete wallet. |
| Delete | Confirmation dialog listing what is deleted (envelope file + Keystore alias `kp-wallet-tee-v1`) and what is not (paper mnemonic, exported copies, old device backups); deletes alias + envelope, returns to onboarding. |
| Lifecycle | `onStop` (non-rotation) locks an unlocked wallet back to the PIN screen and drops unlock state; in-progress onboarding material (mnemonic / questions / pending restore) is cleared and setup returns to the start. |
| Runtime hardening | `FLAG_SECURE`; API 31+ `setHideOverlayWindows(true)`; API 33+ `setRecentsScreenshotEnabled(false)`; `filterTouchesWhenObscured = true` on the ComposeView and decor view; no WebView; no analytics / telemetry / remote config; no `SharedPreferences`; no secret logging. |

Manifest baseline: **zero requested permissions in the merged manifest** (no
`INTERNET`, no camera, no NFC, no storage), `allowBackup=false`,
`fullBackupContent=false`, `usesCleartextTraffic=false`, only `MainActivity`
exported (`MAIN` / `LAUNCHER`). Library manifests are trimmed explicitly in
`app/src/main/AndroidManifest.xml`: androidx.core's merged
`DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` permission + uses-permission are
removed with `tools:node="remove"`, as are the exported
`androidx.profileinstaller.ProfileInstallReceiver` and the
`androidx.startup.InitializationProvider` (emoji2 / profileinstaller /
process-lifecycle initializers are unused). `ui-tooling` (and its exported
`PreviewActivity`) is not a dependency.

---

## 2. What this prototype does NOT do yet

Explicitly out of scope for this increment (see `signer/docs/signer-implementation.md`
§14 and `signer/docs/signer-ui.md` §9):

- **No `DEVICE_CREDENTIAL` / `CryptoObject` / Key Attestation.** The Keystore
  key is generated with `setUserAuthenticationRequired(false)` and
  `setUnlockedDeviceRequired(true)`. It is non-exportable and device-bound,
  but using it does **not** currently require a fresh lock-screen credential
  prompt. The next increment sets `setUserAuthenticationRequired(true)` +
  `setUserAuthenticationParameters(0, AUTH_DEVICE_CREDENTIAL)` (API 30+),
  wraps encrypt/decrypt in `BiometricPrompt` + `CryptoObject`, and verifies the
  attestation certificate chain and `attestationSecurityLevel`.
- **No signing request flow**: no QR / camera scan, no request parsing, no
  transaction review / risk banner / hold-to-sign, no EIP-1559 / EIP-712
  signing, no QR result return, no BLE, no pairing, no watch-only export.
- **No YubiKey / NFC** (Mode B), no PIV, no second YubiKey envelope, no mode
  migration.
- **No multi-wallet / multi-account**, no address book, no activity log, no
  chain whitelist, no payment-PIN change flow, no encrypted-envelope
  export/import, no auto-lock timeout setting (background lock is immediate).
- **No Argon2id on-device benchmark**: parameters come from the Rust core
  default (`m = 131072 KiB, t = 3, p = 1`, `L = 32`); tune after measuring
  target hardware.
- **No root / emulator / tamper detection** (documented as advisory-only in
  the design doc anyway).

### Known implementation limitations

- **JNI panic handling uses `panic = "unwind"`.** The Android native build uses
  Cargo profile `android-release` (`inherits = "release"`, `panic = "unwind"`),
  so the `catch_unwind` guards in `crates/wallet-jni` turn an unexpected panic
  into `{"ok":false,"error":"INTERNAL_ERROR"}` instead of aborting the process.
  The generic Rust `release` profile remains `panic = "abort"` for non-JNI use.
- **PIN and mnemonic are Kotlin `String`s at the JNI boundary.** The Rust JNI
  contract takes `jstring` for `pin` and `mnemonic`, so those immutable copies
  cannot be reliably zeroized; the app drops references and clears its own
  state/char buffers as soon as possible. The native side uses `Zeroizing`
  types. Next increment should take `jbyteArray` / `CharArray` and clear
  buffers explicitly end-to-end.
- **Per-composable `Modifier.filterTouchesWhenObscured` does not exist in
  Compose UI 1.7** (it is a `View` attribute; there is no Compose modifier for
  it). The equivalent protection is applied at the `ComposeView` and decor
  view level (`filterTouchesWhenObscured = true`), which filters obscured
  touches before Compose receives them, plus `setHideOverlayWindows(true)` on
  API 31+.
- **Local Gradle compilation does not include `libwallet_jni.so`.** The
  Rust library is built by CI and copied into
  `app/src/main/jniLibs/<abi>/libwallet_jni.so` before assembling the APK
  (see §4). No fake or stub `.so` is checked in. Without the library the APK
  still installs and opens, but every native call resolves to a structured
  `NATIVE_UNAVAILABLE` error instead of crashing (the diagnostics screen shows
  it), so onboarding cannot complete until the `.so` is packaged.
- **ABIs**: `abiFilters` cover `arm64-v8a`, `armeabi-v7a` and `x86_64`
  (CI builds all three, so the emulator works). No `.so` is assumed to exist
  at local Gradle time.
- **`securityLevel` in the envelope** is the level the app obtained when
  generating the key (`strongbox` only if StrongBox generation succeeded,
  otherwise `tee`). On API 31+ diagnostics reads the actual
  `KeyInfo.securityLevel`. On API 28–30 that field does not exist, so for an
  already-existing alias the level is inferred from the StrongBox feature
  (diagnostics shows `unknown(api<31)` and the requested level separately).

---

## 3. Project layout

```
signer/android/
├── settings.gradle.kts            repos + :app
├── build.gradle.kts               pinned plugin versions (AGP 8.7.3, Kotlin 2.0.21, Compose plugin 2.0.21)
├── gradle.properties              -Xmx1536m, android.useAndroidX=true, nonTransitiveRClass
├── .gitignore                     local.properties, .gradle, build, *.so, keystores
├── gradlew / gradlew.bat          Gradle 8.10.2 wrapper (if present; else use system Gradle 8.10.2)
├── gradle/wrapper/                wrapper jar + properties (Gradle 8.10.2)
└── app/
    ├── build.gradle.kts           compileSdk 35, minSdk 28, Compose BOM 2024.12.01, Material3
    ├── proguard-rules.pro         keeps NativeCore native methods if shrinking is ever enabled
    └── src/main/
        ├── AndroidManifest.xml    no permissions; allowBackup=false; cleartext=false; launcher only
        ├── jniLibs/.gitkeep       CI drops libwallet_jni.so under jniLibs/<abi>/
        ├── res/values/            strings.xml, colors.xml, themes.xml
        ├── res/drawable/          ic_launcher.xml (vector)
        └── java/com/kpwallet/signer/
            ├── MainActivity.kt    FLAG_SECURE, overlay hardening, edge-to-edge, ViewModel wiring
            ├── WalletAppState.kt  state machine, background executor, Keystore/envelope orchestration
            ├── core/NativeCore.kt exact JNI object com.kpwallet.signer.core.NativeCore
            ├── core/NativeBridge.kt JSON boundary, normalized mnemonic, structured errors
            ├── vault/KeystoreVault.kt StrongBox/TEE AES-256-GCM wrap/unwrap/delete/describe
            ├── vault/VaultStore.kt atomic noBackupFilesDir envelope storage
            └── ui/
                ├── Theme.kt       Graphite Vault colors / typography / shapes
                ├── Components.kt  ScreenColumn, Badge, KpCard, NoticeCard, PinDots, PinKeypad, BusyOverlay
                ├── OnboardingScreens.kt  Onboarding, Mnemonic, BackupConfirm, Restore, PinSetup
                ├── UnlockScreen.kt       unlock + backoff + recovery dialog
                ├── WalletScreens.kt      Home, Diagnostics, Settings, DeleteWalletDialog
                └── AppRoot.kt            screen switch + busy overlay + insets
```

`local.properties` (`sdk.dir=...`) is intentionally untracked and listed in
`signer/android/.gitignore`.

---

## 4. Build

### 4.1 Prerequisites

- JDK 17 (`JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64` on the build host)
- Android SDK with `platforms;android-35` and `build-tools;35.0.0`
- Gradle 8.10.2 (bundled wrapper, or `/tmp/gradle-dl/gradle-8.10.2/bin/gradle`)
- For a runnable APK: the Rust JNI library `libwallet_jni.so` copied to
  `app/src/main/jniLibs/<abi>/libwallet_jni.so`

### 4.2 Local configuration

```bash
cat > signer/android/local.properties <<'EOF'
sdk.dir=/tmp/android-sdk
EOF
```

`local.properties` is ignored by git.

### 4.3 Rust native library (built by CI)

`crates/wallet-jni` is a `cdylib` exposing
`Java_com_kpwallet_signer_core_NativeCore_*` symbols. CI cross-compiles it for
Android and copies the result before the Gradle step, for example:

```bash
# arm64-v8a
cargo ndk -t arm64-v8a -o signer/android/app/src/main/jniLibs build --release -p wallet-jni
# armeabi-v7a
cargo ndk -t armeabi-v7a -o signer/android/app/src/main/jniLibs build --release -p wallet-jni
# x86_64 (emulator)
cargo ndk -t x86_64 -o signer/android/app/src/main/jniLibs build --release -p wallet-jni
# produces signer/android/app/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libwallet_jni.so
```

No `.so` is committed (`.gitignore` excludes `app/src/main/jniLibs/**/*.so`).
`app/build.gradle.kts` pins `buildToolsVersion = "35.0.0"` alongside
`compileSdk = 35`, so AGP does not pull a different build-tools release.

### 4.4 Assemble

```bash
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
export GRADLE_USER_HOME=/tmp/gradle-home
# with wrapper:
cd signer/android && ./gradlew :app:assembleDebug --no-daemon
# or with the downloaded distribution:
/tmp/gradle-dl/gradle-8.10.2/bin/gradle -p signer/android :app:assembleDebug --no-daemon
```

Debug APK (without native libs when built locally):

```
signer/android/app/build/outputs/apk/debug/app-debug.apk
```

With CI-provided `.so` files the same command produces an APK containing
`lib/<abi>/libwallet_jni.so`.

### 4.5 Install (device)

```bash
adb install -r signer/android/app/build/outputs/apk/debug/app-debug.apk
```

The debug APK is signed with the local debug keystore. Replacing the signing
certificate or package name invalidates Keystore-bound keys (documented
behavior; wallet must then be restored from the mnemonic).

---

## 5. Flow

```
launch
  └─ Boot: check noBackupFilesDir/kp-wallet-envelope.json
       ├─ absent  → Onboarding
       │              ├─ Create → generateMnemonic → 24-word masked display
       │              │            → backup confirmation (3 positions × 4 options)
       │              │            → PIN setup (enter twice) → seal + verify + atomic write → Home
       │              └─ Restore → 24-word input → validateMnemonic
       │                           → PIN setup → seal + verify + atomic write → Home
       └─ present → Unlock (or corrupt-envelope → restore only)
                      ├─ PIN → Keystore unwrap k_tee → NativeCore.unlockWallet
                      │        → Home
                      ├─ wrong PIN → AEAD_FAILED message; 3+ failures → timed backoff
                      ├─ Keystore key missing / invalidated → fail closed + restore prompt
                      └─ Home → 诊断 / 设置 / 锁定 / 删除钱包
                                 └─ onStop → lock to Unlock (wipes unlock + setup state)
```

Home displays `离线`, `Keystore 包装 + 支付 PIN（原型）`, backup-confirmed
status for the current session, the full EIP-55 address, and the derivation
path. There is no balance, price, dApp or browser surface.

---

## 6. Native JNI contract

`com.kpwallet.signer.core.NativeCore` (Kotlin `object`, `@JvmStatic external`):

```kotlin
selfTest(): String
generateMnemonic(): String
validateMnemonic(phrase: String): Boolean
deriveAccount(mnemonic: String, passphrase: String, index: Int): String
sealWallet(walletId, mnemonic, passphrase, pin, kTeeHex, wrappedKteeB64,
           securityLevel, label, createdAt: Long): String
unlockWallet(envelopeJson, pin, kTeeHex, index: Int): String
```

All JSON returns are `{"ok":true,...}` or `{"ok":false,"error":"CODE"}`.
The app consumes at minimum:

- `generateMnemonic` → `{"ok":true,"mnemonic":"24 words","words":24}`
- `sealWallet` → `{"ok":true,"envelope":"<envelope JSON string>"}`
- `unlockWallet` → `{"ok":true,"index":0,"address":"0x…","addressEip55":"0x…","path":"m/44'/60'/0'/0/0"}`
- errors mapped to UI copy: `AEAD_FAILED`, `KEY_UNAVAILABLE`,
  `KEY_UNWRAP_FAILED`, `INVALID_ENVELOPE`, `INVALID_PIN`,
  `ACCOUNT_MISMATCH`, `ENVELOPE_NO_WRAPPED_KTEE`, `NATIVE_UNAVAILABLE`
  (library missing), `MALFORMED_RESULT`.

Envelope fields used by the app: `v`, `walletId`, `mode` (`tee+pin`),
`factors.tee.keyAlias` (`kp-wallet-tee-v1`), `factors.tee.securityLevel`
(`strongbox` | `tee`), `factors.tee.wrappedKtee` (base64 of
`12-byte IV ‖ AES-GCM ciphertext ‖ 16-byte tag`, with GCM AAD
`kp-wallet/tee-wrap/v1`), `meta.label`, `meta.address`, `meta.path`,
`meta.createdAt`.

The envelope is produced and validated by the Rust core; the app never
constructs or edits envelope crypto fields. The Rust core's V1 AEAD already
authenticates `factors.tee.wrappedKtee` through the envelope AAD, in addition
to the Keystore GCM tag on the wrap blob itself.

---

## 7. Threat notes (prototype)

Aligned with `signer/docs/signer-implementation.md` §12, restricted to what
this increment actually implements:

| Scenario | Behaviour in this prototype |
|---|---|
| Attacker has only the envelope file | Cannot decrypt: needs `k_tee` (AndroidKeyStore, non-exportable) and the payment PIN (Argon2id → KEK → AEAD). |
| Phone lost, locked, attacker has no lock-screen credential | Keystore key is `setUnlockedDeviceRequired(true)` and non-exportable; envelope alone is insufficient. |
| Phone lost and unlocked / malware running as the app UID or root | **Prototype gap:** the Keystore key currently has no per-use user-authentication requirement, so `wrappedKtee` could be unwrapped; the payment PIN is still required to decrypt the envelope (Argon2id raises offline cost). Closing this gap is the next increment (`DEVICE_CREDENTIAL` + `CryptoObject` + attestation). |
| Malicious overlay / tapjacking | `setHideOverlayWindows(true)` (API 31+), `filterTouchesWhenObscured = true` on the ComposeView/decor view, no sensitive action without explicit button press. |
| Screenshots / screen recording / recents thumbnails | `FLAG_SECURE` + `setRecentsScreenshotEnabled(false)` (API 33+). |
| Cloud backup / device-to-device transfer | `allowBackup=false`, `fullBackupContent=false`, envelope stored in `noBackupFilesDir`. |
| Network exfiltration | App requests **zero** permissions, including no `INTERNET`; no WebView, analytics, telemetry, remote config or SDK network calls. |
| Envelope corruption / tampering | Rust core rejects with `INVALID_ENVELOPE` / `AEAD_FAILED`; app fails closed, does not overwrite the old file, offers mnemonic recovery only. |
| Envelope header / mode downgrade | Envelope AAD covers header, factors and meta (Rust core); tampering fails AEAD. |
| Wrong payment PIN | `AEAD_FAILED`; after 3 failures real timed backoff (30 s → 300 s cap); no auto-wipe. |
| Keystore key loss (uninstall/reinstall, invalidated) | Unwrap fails with `KEY_UNAVAILABLE`; app fails closed and shows recovery prompt; never regenerates a key over the old envelope. Recovery writes the new envelope atomically only after the new wallet is sealed and verified. |
| Process death / rotation | Unlocked state is ViewModel-held; rotation retains state; process death returns to Boot → Unlock. `onStop` locks the wallet. |
| Old envelope copies | Not erased by "delete wallet"; deleting removes only the local envelope + Keystore alias. Copies remain decryptable with old factors — documented in the delete dialog and README. |
| Weak PIN | Minimum 8 digits enforced by UI and Rust core (`INVALID_PIN`); Argon2id parameters are the core defaults until benchmarked. |
| Memory disclosure | `k_tee` byte arrays are `fill(0)`-ed; Rust uses zeroizing types; no secret logging. Kotlin `String` copies of PIN/mnemonic remain a documented limitation of the current JNI signature. |

Residual risks for a production signer (not addressed here): no
`DEVICE_CREDENTIAL` per-use auth, no attestation, no signing-request
verification, no trusted display, no anti-rollback, no root/tamper detection,
debug build signing key, no on-device hardware test of StrongBox behavior.

---

## 8. Local build verification

Build host: JDK 17 (`openjdk 17.0.21.1`, `javac` present), Android SDK at
`/tmp/android-sdk` with `platforms;android-35` and `build-tools;35.0.0`,
Gradle 8.10.2, `GRADLE_USER_HOME=/tmp/gradle-home` (with a machine-local
proxy entry in `/tmp/gradle-home/gradle.properties`; not part of the repo).

Command:

```bash
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
export GRADLE_USER_HOME=/tmp/gradle-home
/tmp/gradle-dl/gradle-8.10.2/bin/gradle -p signer/android assembleDebug \
  --no-daemon --console=plain
```

Result: `BUILD SUCCESSFUL` · 37 actionable tasks · APK at
`signer/android/app/build/outputs/apk/debug/app-debug.apk` (24,509,955 bytes,
debug-signed with the local debug keystore).

`aapt2 dump badging` / `aapt2 dump xmltree --file AndroidManifest.xml` on the
built APK:

```
package: name='com.kpwallet.signer' versionCode='1' versionName='0.1.0-prototype' compileSdkVersion='35'
minSdkVersion=28   targetSdkVersion='35'
uses-permission count: 0
launchable-activity: com.kpwallet.signer.MainActivity
exported components: MainActivity only
allowBackup=false  fullBackupContent=false  usesCleartextTraffic=false
native-code: 'arm64-v8a' 'armeabi-v7a' 'x86_64'   (only androidx.graphics.path.so; libwallet_jni.so not present locally)
```

`apksigner verify --verbose` reports a valid v2 signature (debug keystore).
The local APK is a compile/layout artifact only: without the CI-built
`libwallet_jni.so` the app opens but native calls report `NATIVE_UNAVAILABLE`.
On-device flows (StrongBox/TEE key generation, Argon2id timing, envelope
seal/unlock) were not executed here and require a device or emulator run with
the Rust `.so` packaged. `local.properties` points at `/tmp/android-sdk` on
the local build host and is not committed.
