# Phase 0 协议与核心实现冻结决议（Increment 1）

本文件记录 Increment 1 中对文档未明确之处采用的保守解释。它们一经人工核验通过即作为 v1 基线冻结；任何变更必须同步代码、测试向量与协议文档。

## D1. sigA / sigB 预哈希签名

- `msgA = SHA-256("kp-wallet/request/v1" || deterministic_cbor(request \ sigA))`
- `msgB = SHA-256("kp-wallet/response/v1" || deterministic_cbor(response \ sigB))`
- ECDSA P-256 直接对 32 字节摘要签名/验签（prehash），**不做二次 SHA-256**。
- 签名文本 `p256:<base64url no pad>`，64 字节 `r||s`，强制 low-S；高-S、错误前缀、错误长度、尾随字节全部拒绝。

## D2. watch-only 的 sigB 域

协议未单独定义 watch-only 域字符串，因此 watch-only 描述符的 `sigB` 使用响应域：
`SHA-256("kp-wallet/response/v1" || deterministic_cbor(descriptor \ sigB))`。
若后续要独立域，必须新增 `kp-wallet/watch-only/v1` 并升级协议版本。

## D3. 身份公钥编码

`p256:<base64url no pad>` + 压缩 SEC1 点（33 字节）。解码兼容 33/65 字节 SEC1。公钥文本仅用于配对/指纹/测试；生产身份密钥必须来自平台 Keystore / Secure Enclave，`signing_key_from_seed` 仅为测试确定性辅助函数，不得用于生产密钥生成。

## D4. 信封 AAD 结构

`AAD = deterministic_cbor({v, walletId, mode, kdf, factors, meta, aead:{alg, nonce}})`。
- `aead` 为嵌套 map `{alg, nonce}`，不包含 `ciphertext` / `tag`；
- 值为 `None` 的可选字段在 CBOR 中省略；JSON 中 `wrappedKtee: null` 规范化为省略；
- AAD 与 JSON key 顺序无关；
- 解密前校验版本 / 算法 / mode / 因子 / AAD，任一不符 fail closed，不尝试回退算法。

## D5. 信封与 YubiKey 因子

以 `signer/docs/envelope.schema.json` 为准：`yubikey+pin` 不含 `tee` 因子（文档 §4.1 JSON 示例中的 `tee` 字段与 schema 冲突，按 schema 拒绝）。信封 v1 盐值必须解码为恰好 16 字节；Argon2id 参数边界 m 8192..=1048576 KiB、t 1..=64、p 1..=16。

## D6. 协议结构校验（偏严）

- `requestId` 长度 16..=128 字节；`walletId` 必须为 32 位小写 hex；`account.path` 必须匹配 `m(/[0-9]+'?)+`；地址为 `0x` + 40 hex。
- 请求有效期 `expiresAt - createdAt` 必须在 (0, 300] 秒；默认时钟偏差 30 秒。
- `kind` 与载荷严格互斥：transaction 仅 tx；typedData 仅 typedData（对象）；message 仅 message；`messageFormat` 仅 utf8/hex。
- `source.type=dapp` 时 `origin`/`method` 必填；`method` 允许列表 `eth_sendTransaction` / `eth_signTypedData_v4` / `personal_sign`，且必须与 kind 匹配；`eth_sign` 与其他方法返回 `UNSUPPORTED_METHOD`。
- `tx.from` 若存在必须等于 `account.address`（大小写不敏感）。
- 响应语义严格：signed 不得带 reasonCode/reason；rejected 不得带 result；交易结果只允许 signedTx/txHash，消息与 typedData 结果只允许 signature。
- 17 个 reasonCode 全部建模，大小写与文档一致。

## D7. ReplayCache

- 单次 requestId 使用；默认保留 300+30+60=390 秒；
- 有界：达到容量时先清理过期项，仍满则返回 `INTERNAL_ERROR`（fail closed）；
- 仅在 `sigA` 验签通过后插入；过期/非法生命周期请求不占用缓存。

## D8. CBOR 解码严格性

`wallet-cbor` 解码要求 map key 已按 RFC 8949 §4.2.1 core deterministic 规则（确定性编码的**字节序**）排序；非规范顺序、重复 key、不定长、tag、float、非最短编码、尾随数据、越界深度（>32）、单项 >128 KiB 全部拒绝。编码器对输入 map 按编码后 key 的字节序排序（text key 场景下与 length-first 等价）。单项上限 128 KiB 与协议最大响应一致；请求/watch-only/信封仍由各入口在解码前限制为 64 KiB。解码器对数组/映射的初始容量预分配上限 256，避免声明长度放大内存。

## D9. 下一增量必须补齐的绑定

- `account.index` 与 `account.path` 的对应关系在协议层未校验（schema 未定义映射）；下一增量 BIP32 派生层必须按 `index` 与 `path` 同时核对派生结果并绑定 `account.address`，否则不得进入签名阶段。
- 交易解码 / ERC-20 / EIP-712 / viewerSummary 的真实对照尚未实现；当前仅提供 `DecodedTxSummary` 对照钩子。

## D10. 依赖安全修订（2026-12-18）

初始解析的 `p256 0.13.2` 经 `elliptic-curve 0.13.8` 拉入 `crypto-bigint 0.5.5`，触发 `RUSTSEC-2026-0387`（常数时间操作存在时序可变性）。已将 `wallet-protocol` 升级为 `p256 = "0.14"`，锁定 `p256 0.14.0` / `ecdsa 0.17.1` / `elliptic-curve 0.14.3` / `crypto-bigint 0.7.12`；API 适配仅为 `VerifyingKey::to_encoded_point` → `to_sec1_point`，测试向量与签名结果不变。`cargo-deny check advisories bans licenses sources` 本地通过。

## D11. 复核后修订（2026-12-18）

针对独立复核 NB-1/NB-2/NB-3/NB-4/NB-5 的处理：

- **NB-1**：`wallet-cbor::MAX_ITEM_BYTES` 提升至 128 KiB（131072），使 128 KiB 响应上限可达；请求（64 KiB）、watch-only（64 KiB）、信封 JSON（64 KiB）仍由协议/信封入口先做总长检查。新增 80 KiB `signedTx` 响应往返测试与 >128 KiB 拒绝测试。
- **NB-2**：CBOR map key 排序改为 RFC 8949 §4.2.1 纯字节序；新增混合类型 key 向量（24 编码 `0x1818` 先于 false 编码 `0xf4`）；text-key 场景下 AAD/协议向量不变。
- **NB-3**：CBOR 数组/映射按声明长度预分配上限 256，其余按需增长。
- **NB-4**：`rust-version` 统一提升至 1.87（p256 0.14 / ecdsa 0.17 / elliptic-curve 0.14 的 MSRV）。
- **NB-5**：新增 `validate_response_for_request(request, response, derived_address)`，绑定 `requestId`、`result.kind`、`signerAddress`；调用方仍必须调用 `verify_sig_b`。导出并补测试。

---

# Phase 0 · Increment 2 冻结决议（BIP39/BIP32 / 地址 / RLP / EIP-155 & EIP-1559）

## D12. 助记词策略

- 钱包创建/恢复严格要求 24 词（256 bit 熵），使用 `mnemonic::validate_mnemonic` 与 `mnemonic_to_seed_24`。
- `mnemonic::mnemonic_to_seed` 是 BIP39 标准 helper（接受 12/15/18/21/24 词 + 校验和），仅用于官方向量与测试（例：Hardhat 12 词地址向量）；signer 生产路径不得调用它。
- BIP39 使用 `bip39 2.2.2`（NFKD 规范化、PBKDF2-HMAC-SHA512 2048 轮、salt `"mnemonic" + passphrase`）；助记词/seed 用 `Zeroizing`，不写日志。

## D13. BIP32 派生

- 主密钥：HMAC-SHA512(key=`"Bitcoin seed"`, data=seed 16..=64B)；`IL` 必须是合法非零 secp256k1 标量，`IR` 为链码。
- 子派生：硬化 `0x00||k||ser32(index|0x80000000)`；普通 `compressed_pubkey||ser32(index)`；拒绝 `IL >= n`、子密钥为 0、depth 溢出、index ≥ 2^31。
- 路径严格解析：仅 `m` / `m/...`；拒绝空段、前导零、负号、大写 `M`、重复 `'`、越界索引。
- 以太坊账户路径固定 `m/44'/60'/0'/0/{index}`（`derive_eth_account`）。
- `ExtendedPrivateKey` 的 secret/chain_code 实现 `ZeroizeOnDrop`，`Debug` 脱敏。

## D14. EVM 地址与 EIP-55

- 地址 = `keccak256(uncompressed_pubkey[1..65])[12..32]`（65 字节 `0x04||X||Y`）。
- 压缩公钥经 `k256::PublicKey::from_sec1_bytes` 解压后计算。
- EIP-55：对 40 位小写 hex 做 keccak256，hash nibble ≥ 8 的字母大写；`parse_address` 对混合大小写强制校验和，全小写/全大写接受，仅接受小写 `0x` 前缀。

## D15. RLP / EIP-155 / EIP-1559

- RLP 编码器：单字节 <0x80 原样；短/长字符串与列表；整数最短大端，0 编码为空串；不保留前导零。
- EIP-155（chain_id ≥ 1）：签名摘要 `keccak(rlp([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]))`；`v = 2*chainId + 35 + yParity`；signed raw 为 `rlp([nonce, gasPrice, gasLimit, to, value, data, v, r, s])`；`chain_id == 0` 拒绝。
- EIP-1559（type 2）：`0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, yParity, r, s])`；签名摘要 `keccak(0x02 || rlp([...前 9 项...]))`；`maxFeePerGas >= maxPriorityFeePerGas`，`chainId >= 1`。
- accessList 项为 `[address(20B), [storageKey(32B)...]]`；空列表编码为 `0xc0`。
- `to = None` 表示合约创建，RLP 编码为空串。
- 签名：k256 0.14 / ecdsa 0.17 确定性 RFC6979，low-S 强制；只接受 yParity 0/1；r/s 非零且在曲线阶内。
- `txHash = keccak256(raw signed bytes)`（含 type byte）。
- `recover_signer(digest, y_parity, r, s)` 拒绝高-S、yParity>1、零 r/s、越界标量，返回地址。

## D16. 依赖

- `wallet-chain` 新增依赖：`bip39 2.2.2`、`k256 0.14.0`（ecdsa 0.17.1 / elliptic-curve 0.14.3 / crypto-bigint 0.7.12，与 Increment 1 的 p256 0.14 同族）、`sha3 0.10.9`、`hmac 0.12`、`sha2 0.10`、`getrandom 0.2`、`zeroize 1`、`hex 0.4`。
- `cargo-deny` 本地通过（advisories/bans/licenses/sources ok）。

## D17. 下一增量义务

- EIP-712 typed data 哈希与签名；交易解码 / ERC-20 / viewerSummary 实对照；签名端 signer 必须使用 `mnemonic_to_seed_24` 与 `derive_eth_account` 并强制绑定 `account.index`↔`path`↔`address`；Phone A 必须调用 `validate_response_for_request` + `verify_sig_b` + 恢复签名地址核对。

## D18. Increment 2 复核后修订

针对 `docs/reviews/phase-0-increment-2.md` 的 Medium 项：

- **NB-3**：`mnemonic_to_seed` / `mnemonic_to_seed_24` 现在都强制 24 词校验和；12/15/18/21 词仅通过显式命名的 `mnemonic_to_seed_for_vectors`（仅测试向量）可用，bip32 Hardhat 向量测试改用该 helper。
- **NB-1**：`bip39` 启用 `zeroize` feature；`seed_from_mnemonic` 将 `to_seed` 的 `[u8;64]` 临时值显式 `zeroize` 后移入 `Zeroizing`。
- **NB-2**：`hmac_sha512` 返回 `Zeroizing<[u8;64]>`；BIP32 的 `IL` 与 hardened 派生数据使用 `Zeroizing`，drop 清零。
- 复核报告其余非阻断项（curve point 校验、路径错误码、accessList 边界、fuzz 基线、更多向量）记录为下一增量/加固阶段处理。

---

# Phase 0 · Android 签名端 Increment A1 决议

## D19. Android 原型边界与 Keystore 因子

- 交付 `signer/android`（Kotlin/Compose，包名 `com.kpwallet.signer`，minSdk 28，target/compileSdk 35，Kotlin 2.0.21，AGP 8.7.3，Gradle 8.10.2，JDK 17）+ `crates/wallet-jni`（JNI 桥）。
- Manifest 不声明任何权限（尤其无 `INTERNET`），`allowBackup=false`、`fullBackupContent=false`、`usesCleartextTraffic=false`，仅 launcher Activity 导出；`FLAG_SECURE`、`setHideOverlayWindows(true)`（API 31+）、`setRecentsScreenshotEnabled(false)`（API 33+）；无 WebView、无遥测、无远程配置。
- 信封格式沿用 `wallet-core` v1；`wallet-jni::sealWallet` 以 `Mode::TeePin`、Argon2id(m=131072,t=3,p=1)、`Aes256Gcm`、`keyAlias="kp-wallet-tee-v1"`、随机 `walletId`/`salt_pin`/`salt_kek` 生成。加密明文为 BIP39 derived 64-byte seed（`SeedPayload{seed=64B, passphrase=None}`，passphrase 已在派生时折叠），不存明文助记词/seed 于 Kotlin 层。
- Keystore 因子：AES-256-GCM 非导出密钥（`setIsStrongBoxBacked(true)` 当且仅当设备声明 `android.hardware.strongbox_keystore` 且实际可用，否则 TEE）；随机 32 字节 `k_tee` 用该密钥包装，`wrappedKtee = base64(iv12 || ciphertext || tag16)` 存入信封 `factors.tee.wrappedKtee`；解锁时 Keystore 解包得到 `k_tee`，JNI 调用后立即 `fill(0)`。设置 `setUnlockedDeviceRequired(true)`。
- **原型限制（明确披露，不宣称完整 Mode A）**：本增量未启用 `setUserAuthenticationRequired(true)` / `setUserAuthenticationParameters(0, AUTH_DEVICE_CREDENTIAL)` + `BiometricPrompt CryptoObject` 逐次认证，未做 Key Attestation 校验；UI、诊断页与 README 必须标注「原型」边界。下一增量接入 DEVICE_CREDENTIAL + attestation + StrongBox 实测。
- 助记词 24 词只在创建时显示一次，默认遮蔽、需按住/切换显示；3 个随机位置词确认后才进入 PIN 设置；不复制、不分享、不写日志。
- 支付 PIN ≥8 位，自绘数字键盘（不走系统输入法）；PIN 仅进入 Rust Argon2id。失败退避由 UI 层控制；错误 PIN 表现为 `AEAD_FAILED`。
- 信封存放在 `context.noBackupFilesDir/kp-wallet-envelope.json`，写入采用临时文件 + `fd.sync()` + rename；删除钱包同时删除信封与 Keystore alias（`deleteEntry`）。
- JNI 返回固定错误码：`INVALID_ENVELOPE` / `AEAD_FAILED` / `ACCOUNT_MISMATCH` / `INVALID_PIN` / `BAD_INPUT` / `INTERNAL_ERROR`；不返回 seed/私钥；unlock 返回地址/路径/索引。
- CI 新增 `android` job（必需检查）：安装 JDK17、Android SDK 35、build-tools 35、NDK 27.0.12077973，交叉编译 `wallet-jni`（arm64-v8a/armeabi-v7a/x86_64），Gradle assembleDebug，上传 artifact `kp-wallet-signer-debug-apk`（可安装 APK，保留 14 天）。
- 下一增量义务：二维码扫描（CameraX/ML Kit）+ 独立请求解析审核 + 签名 + 结果回传；DEVICE_CREDENTIAL + attestation；YubiKey Mode B/NFC；BLE/Local Transport；恢复/迁移。
