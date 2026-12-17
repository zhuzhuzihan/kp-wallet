# 签名端（Signer）实现文档

- 版本：0.1
- 日期：2026-12-17
- 状态：设计基线
- 对应设备：Phone B（离线签名端 / 授权端）
- 配套文档：[信封 Schema](envelope.schema.json)

---

## 1. 文档目的与范围

本文档定义加密钱包「签名端」的实现基线。签名端负责：

- 接收并校验展示端（Phone A）提交的签名请求；
- 独立解析交易，不信任展示端的文字摘要；
- 管理 seed 密文信封（envelope）及解锁因子；
- 在用户确认后完成签名，并把签名结果返回展示端；
- 在无法验证、因子缺失或状态异常时 fail closed。

不在本文档范围内：

- 展示端的余额展示、RPC 查询、地址簿 UI；
- 区块链节点 / bundler / 中继服务的部署；
- 除签名请求和签名结果之外的业务功能。

### 1.1 关键设计结论

1. 本地只保存 **seed 密文信封**。明文 seed 只在解锁后的内存中存在，签名完成后立即清零。
2. 签名端支持两种主要密钥存储模式：
   - **Mode A**：TEE / Secure Enclave + 锁屏凭证 + 支付 PIN；
   - **Mode B**：YubiKey 5 NFC + YubiKey 认证 + 支付 PIN。
3. 锁屏密码不是 KDF 输入，通过系统认证 API 约束 TEE 密钥的使用；支付 PIN 才进入 Argon2id。
4. YubiKey 5 NFC **不支持 secp256k1**，因此：
   - 普通 EOA 模式下，YubiKey 负责释放解锁因子，secp256k1 签名在 Phone B 内存中完成；
   - 若要求私钥完全不进入手机内存，走可选的 P-256 智能账户路线（见第 8 节）。
5. 签名端不信任展示端提交的任何摘要字段，必须自己解码交易原文。
6. 任何模式都必须保留助记词恢复路径；本地密文不是备份。

---

## 2. 系统角色与信任边界

```
┌────────────────────┐      二维码 / BLE(端到端加密)      ┌────────────────────┐
│ Phone A（展示端）  │ ─────────────────────────────────▶ │ Phone B（签名端）  │
│ 在线、只读、组装交易│ ◀───────────────────────────────── │ 离线、解析、签名    │
└────────────────────┘                                    └─────────┬──────────┘
                                                                  │ NFC (ISO 7816 / CTAP2)
                                                                  ▼
                                                        ┌────────────────────┐
                                                        │ YubiKey 5 NFC      │
                                                        │ FIDO2 / PIV        │
                                                        └────────────────────┘
```

| 组件 | 信任等级 | 职责 |
|---|---|---|
| Phone A 展示端 | 不可信输入源 | 查询链上数据、组装未签名交易、提交请求、广播签名后的交易 |
| Phone B 签名端 | 签名信任域 | 校验请求、解码交易、因子解锁、账户签名、清零 |
| YubiKey 5 NFC | 硬件信任根 | FIDO2 `hmac-secret`、PIV 9D RSA 解密、PIV 9C P-256 签名 |
| 二维码 / BLE | 不可信传输 | 只传输已签名或可验证的请求 / 响应 |
| 蓝牙模块 / NFC 读卡器 | 不可信管道 | 仅转发密文或 APDU，不持有密钥 |

### 2.1 签名端的信任假设

- 签名端只在可信设备上运行：系统未 root / 未越狱、锁屏启用、安装包签名校验通过。
- 用户输入支付 PIN 的界面由签名端自己绘制，禁止截屏、录屏、悬浮窗覆盖。
- 展示端可能被完全攻破；它提交的 `viewerSummary`、地址簿、金额说明均视为不可信。
- YubiKey 是独立的硬件安全元件，其 PIN 校验和触摸策略由固件执行。

---

## 3. 密钥存储模式

### 3.1 统一模型

所有模式都遵循同一结构：

```
因子输出（32 字节若干） ──HKDF-SHA256──▶ KEK ──AEAD──▶ seed 信封（磁盘）
```

不同模式通过不同 HKDF `info` 做域分离，不允许跨模式复用 KEK。

**加密对象与密钥层次：**

- 落盘的是 seed 材料的 AEAD 密文；加密密钥是 KEK，KEK 不落盘，每次解锁时由因子临时派生。
- KEK 是**确定性派生**的：相同 walletId、mode、因子输出、支付 PIN 和 salts 每次都会得到相同的 32 字节 KEK。「临时」指生命周期只在内存中，不表示每次解锁随机生成新值。
- 任一输入变化（支付 PIN、TEE 因子、YubiKey credential/salt、walletId、HKDF salt 或 mode info）都会得到不同的 KEK，旧信封将无法解密；改 PIN 或更换硬件后必须用旧因子解出 seed，再按新因子重新加密信封。
- seed 不是被 secp256k1 私钥加密；方向相反：seed 解密后经 BIP32 派生 secp256k1 私钥，私钥只在签名瞬间存在于内存中。
- TEE 密钥 / YubiKey hmac-secret / 支付 PIN 不是直接的文件加密密钥，它们只是 KEK 的派生输入。
- Mode B 的 YubiKey 不保存 seed 密文，也不保存 KEK；它只释放 32 字节因子（或解密 shard）。
- 可选的 P-256 智能账户模式是例外：链上身份由 YubiKey 的 P-256 密钥承担，手机不保存 seed。

**公共输入：**

- `seed` 材料：BIP39 24 词助记词（256 bit 熵）或由其派生的 BIP32 seed；实现必须固定一种编码，本文档默认加密 24 词助记词。BIP32 签名密钥由该 seed 材料派生。
- `salt_pin`：16 字节随机值，存于信封。
- `salt_kek`：16 字节随机值，存于信封。
- `walletId`：16 字节随机值，十六进制 32 字符。
- `pay_pin`：用户支付 PIN，最低 8 位；不得与锁屏密码、YubiKey PIN 复用。

**支付 PIN 因子：**

```
k_pin = Argon2id(pay_pin, salt_pin, m = 131072 KiB, t = 3, p = 1, L = 32)
```

参数在目标机型上实测基准后固化进信封头。不同设备能力不同，可在 64–256 MiB 区间调整。

### 3.2 Mode A：TEE / Secure Enclave + 锁屏凭证 + 支付 PIN

**因子组成：**

| 因子 | 类型 | 获取方式 |
|---|---|---|
| TEE 因子 `k_tee` | 设备硬件 | Keystore / Secure Enclave 中不可导出的密钥，锁屏凭证授权后使用 |
| 支付 PIN `k_pin` | 知识 | Argon2id(pay_pin) |

**派生公式：**

```
k_tee = TEE_OP(alias, "kp-wallet/tee/v1" || walletId)
KEK_A = HKDF-SHA256(
    ikm  = k_tee || k_pin,
    salt = salt_kek,
    info = "kp-wallet/kek/a/v1",
    L    = 32
)
```

`TEE_OP` 有两种实现：

1. **HMAC-SHA256 密钥**（优先）：TEE 内生成不可导出的 HMAC 密钥，用固定标签计算 `k_tee`，密钥永不出 TEE。
2. **AES-256-GCM 包装**（StrongBox 不支持 HMAC 时）：生成随机 32 字节 `k_tee`，用 TEE 内不可导出的 AES 密钥包装后存入信封 `factors.tee.wrappedKtee`；每次解锁时经系统认证后由 TEE 解密得到明文 `k_tee`，只存在内存中。

**锁屏凭证的定位：**

- 不是 HKDF 输入；App 不读取、不索取、不保存锁屏密码。
- 通过在 Keystore / Secure Enclave 密钥上设置「每次使用时需要设备凭证认证」实现。
- 建议使用 `validity = 0` 的逐次认证，禁止 5 分钟缓存窗口。
- 设备未设置安全锁屏时，Mode A 拒绝启用。

**Android 实现要点：**

- 生成密钥时设置：
  - `setIsStrongBoxBacked(true)`（API 28+，不可用时降级 TEE 并提示）；
  - `setUserAuthenticationRequired(true)`；
  - `setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL)`（API 30+）；
  - `setUnlockedDeviceRequired(true)`（API 28+）。
- 通过 `BiometricPrompt` + `CryptoObject` 触发密钥操作，认证方式仅允许 `DEVICE_CREDENTIAL`；不同 API 级别 / 厂商 ROM 需实测 CryptoObject 与 DEVICE_CREDENTIAL 组合的可用性。
- 使用 Key Attestation 校验证书链与 `attestationSecurityLevel`，拒绝软件密钥和模拟器。
- 卸载 App 会删除 Keystore 密钥；卸载重装后只能使用助记词恢复。
- 更换 App 签名证书或包名可能导致 Keystore 绑定失效，升级签名必须保持一致。

**iOS 实现要点：**

- 在 Secure Enclave 生成 P-256 密钥，设置 `SecAccessControl` 的设备凭证（device passcode）约束；按 iOS 版本确认可用性。
- 用一个构建时确定、私钥已丢弃的固定 P-256 公钥做 ECDH：SE 私钥 + 固定公钥得到稳定共享密钥，经 HKDF 派生 `k_tee`；只有 SE 能计算该共享密钥。
- 备选：Keychain 中 `ThisDeviceOnly` + access control 的随机 32 字节项；硬件绑定弱于 Secure Enclave。
- Secure Enclave 密钥不会随 iCloud 备份迁移；Keychain 项可能卸载后残留，钱包重置时必须显式清理。
- 更改锁屏密码时，绑定设备凭证的密钥一般仍然可用，无需重加密信封；若使用生物识别约束，注意录入新指纹会使 `.biometryCurrentSet` 密钥失效。

### 3.3 Mode B：YubiKey 5 NFC + YubiKey 认证 + 支付 PIN

**因子组成：**

| 因子 | 类型 | 获取方式 |
|---|---|---|
| YubiKey 因子 `k_hw` | 物理硬件 | FIDO2 `hmac-secret`（PIN + 触摸）或 PIV 9D RSA 解密 shard |
| 支付 PIN `k_pin` | 知识 | Argon2id(pay_pin) |

**首选实现：FIDO2 hmac-secret**

- 创建 FIDO2 credential 时启用 `hmac-secret` 扩展；
- 设置 FIDO2 PIN；
- 解锁时执行 `authenticatorGetAssertion`，传入 32 字节固定 `salt_hw`，要求 user verification（PIN）和 user presence（触摸）；
- YubiKey 返回 32 字节 HMAC 输出：
  ```
  k_hw = FIDO2_HMAC_SECRET(credentialId, salt_hw)
  ```
- 解析 assertion 时检查 UP / UV flag，验证 credential ID 与 `credentialId` 一致。

**派生公式：**

```
KEK_B = HKDF-SHA256(
    ikm  = k_hw || k_pin,
    salt = salt_kek,
    info = "kp-wallet/kek/b/v1",
    L    = 32
)
```

**备用实现：PIV 9D RSA-2048 OAEP**

- PIV 9D 槽生成 RSA-2048 密钥，设置 PIN 与 touch policy（建议 `always`）；
- 生成随机 32 字节 shard，使用 RSA-OAEP-SHA256 公钥加密，密文存于信封 `factors.yubikey.shardCiphertext`；
- 解锁时通过 NFC 发送 PIV `GENERAL AUTHENTICATE` 让 YubiKey 解密，得到 shard；
- `KEK_B = HKDF-SHA256(shard || k_pin, salt_kek, "kp-wallet/kek/b/v1")`。

**必须避免的做法：**

- **不要用 PIV ECDH 作为解锁门。** 如果 Phone B 持有对端静态私钥，它自己可以算出同一个共享密钥，YubiKey 没有起硬件门作用。
- **不要只验证 PIV 9C 的 P-256 签名再在 App 内决定是否解密。** 恶意 App 可以跳过验证；签名只能作为授权审计凭证，不能作为 KEK 因子。
- **不要把随机化 ECDSA 签名当作 KDF 输入**，输出不稳定。

**端口与 PIN 策略：**

- FIDO2 PIN 与 PIV PIN 是分开的；若同时使用 FIDO2 与 PIV，需要分别管理。
- FIDO2 PIN 连续错误通常 8 次后锁定，重置 FIDO2 会清除 credential。
- PIV PIN 3 次错误锁定，PUK 可解锁（需要预先设置 PUK）。
- 单把 YubiKey 是单点故障；建议配置第二把 YubiKey 的第二份信封，或保留助记词恢复。

### 3.4 可选混合模式

```
KEK_AB = HKDF-SHA256(
    ikm  = k_tee || k_hw || k_pin,
    salt = salt_kek,
    info = "kp-wallet/kek/ab/v1",
    L    = 32
)
```

用途：要求设备绑定 + 物理密钥同时存在的高价值场景。

代价：任何一方（设备或 YubiKey）丢失都不能直接解密信封，换机必须使用助记词或重新配置；灵活性差。默认不建议作为主模式。

### 3.5 seed 派生与签名

- `seed` 为 BIP39 24 词（256 bit 熵），可选 BIP39 passphrase。
- 派生路径：`m/44'/60'/0'/0/0`；多账户使用后续索引。
- 使用 libsecp256k1；签名流程：
  - EIP-1559（type 2）和 legacy（type 0）至少支持；
  - EIP-2930（type 1）可选；
  - 签名哈希包含 chainId（EIP-155 重放保护）；
  - RFC6979 确定性 nonce；
  - low-S 规范化；
  - 使用平台安全随机数生成器仅用于盐、nonce、临时密钥。
- 签完名后对 seed、BIP32 根节点、secp256k1 私钥、HKDF 输出执行显式清零。
- 严禁将 seed 或私钥写入磁盘、日志、剪贴板、通知、备份、转储。

---

## 4. seed 密文信封

### 4.1 示例

```json
{
  "v": 1,
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "mode": "yubikey+pin",
  "kdf": {
    "argon2id": {
      "m": 131072,
      "t": 3,
      "p": 1,
      "salt": "base64..."
    },
    "hkdf": {
      "salt": "base64...",
      "info": "kp-wallet/kek/b/v1"
    }
  },
  "factors": {
    "tee": {
      "keyAlias": "kp-wallet-tee-v1",
      "securityLevel": "strongbox",
      "wrappedKtee": null
    },
    "yubikey": {
      "method": "fido2-hmac-secret",
      "credentialId": "base64url...",
      "salt": "base64...",
      "transport": "nfc",
      "requiresTouch": true
    }
  },
  "aead": {
    "alg": "aes-256-gcm",
    "nonce": "base64...",
    "ciphertext": "base64...",
    "tag": "base64..."
  },
  "meta": {
    "address": "0x...",
    "path": "m/44'/60'/0'/0/0",
    "createdAt": 1730000000
  }
}
```

### 4.2 字段说明

| 字段 | 说明 |
|---|---|
| `v` | 信封版本，当前为 `1`；未知版本拒绝加载 |
| `walletId` | 16 字节随机值，十六进制 32 字符 |
| `mode` | `tee+pin` / `yubikey+pin` / `tee+yubikey+pin` |
| `kdf.argon2id` | Argon2id 参数与 salt；任何未知参数结构拒绝 |
| `kdf.hkdf` | HKDF salt 与 info；info 必须与 mode 匹配 |
| `factors.tee` | Mode A / 混合模式必填；包含 keyAlias、安全等级、可选 wrappedKtee |
| `factors.yubikey` | Mode B / 混合模式必填；包含 method、credentialId 或 PIV 字段、salt、transport |
| `aead` | AEAD 算法、nonce、密文、tag |
| `meta` | 地址、派生路径、创建时间；用于 UI 与一致性校验 |

### 4.3 AEAD 与 AAD

- 默认：AES-256-GCM，12 字节随机 nonce，16 字节 tag。
- 备选：XChaCha20-Poly1305，24 字节随机 nonce。
- 每份信封独立随机 nonce；禁止复用 key + nonce。
- AAD 为规范化 CBOR 编码的信封头（不包含 `ciphertext`、`tag`、`nonce` 之外的易变字段；`nonce` 可纳入或由 AEAD 自身校验）：
  ```
  AAD = deterministic_cbor({
    v, walletId, mode, kdf, factors, meta, aead.alg, aead.nonce
  })
  ```
- 加载时：
  1. 校验版本、算法、mode、必填因子；
  2. 重新计算 AAD；
  3. AEAD 解密失败即 fail closed，不尝试其他算法或猜测。

### 4.4 加密内容

建议 `seed` 解密后为包含以下字段的二进制结构，整体作为 AEAD 明文：

```
[version: 1][seed_length: 2][seed][bip39_passphrase_flag: 1][passphrase_length: 2][passphrase]
```

或简化为只加密 BIP39 seed；具体编码必须在实现中固定版本并测试。

### 4.5 原子写入与版本

- 写文件使用临时文件 + `fsync` + `rename`。
- 保留旧文件直到新文件校验通过；但旧信封副本泄露的风险要在文档与 UI 中提示。
- 解析失败时，不覆盖、不重建、不生成新 TEE 密钥；进入恢复流程。
- 禁止从旧版本信封静默降级；迁移必须显式确认。

---

## 5. 因子实现细节

### 5.1 TEE / Secure Enclave 因子

| 平台 | 机制 | 注意事项 |
|---|---|---|
| Android | StrongBox / TEE Keystore 密钥，auth-per-use | 校验 attestation；StrongBox 不可用时提示降级；卸载删除密钥 |
| iOS | Secure Enclave P-256 ECDH（优先）或 Keychain 受控项 | SE 密钥不随备份迁移；卸载后 Keychain 可能残留；显式清理 |

**认证行为：**

- 每次使用 TEE 因子都需要系统认证；不要只检查「设备已解锁」。
- 若用户移除锁屏密码或关闭安全锁屏，Mode A 立即拒绝解锁。
- 若密钥因生物识别变更、系统策略等原因失效（`KeyPermanentlyInvalidatedException` 等），进入恢复流程，不要自动重建。
- 认证提示 UI 由系统提供；支付 PIN 输入界面由 App 提供，必须防止截屏、录屏、悬浮窗覆盖、输入法记录。

### 5.2 YubiKey 5 NFC 因子

**FIDO2：**

- AID：`A0 00 00 06 47 2F 00 01`。
- 创建 credential：`authenticatorMakeCredential`，启用 `hmac-secret` 扩展，设置 PIN。
- 解锁：`authenticatorGetAssertion`，`hmac-secret` 输入 salt（32 字节），PIN + 触摸后返回 32 字节输出。
- 校验 assertion 的 credential ID、UP flag、UV flag。
- 可使用 Yubico Android / iOS SDK，或自实现 CTAP2 over NFC；若自实现，必须覆盖 APDU 分片与错误码。

**PIV 备用：**

- AID：`A0 00 00 03 08 00 00 10 00 01 00`。
- 9D 槽 RSA-2048 密钥，OAEP-SHA256 解密 shard；设置 PIN policy 与 touch policy。
- 9C 槽 P-256 密钥仅用于可选的授权凭证或智能账户签名，不参与 Mode B 的 KEK 释放。
- 每次先验证 PIN，再执行 GENERAL AUTHENTICATE；确保触摸提示出现。

**PIN / PUK / 重试：**

- 初始化时应修改默认 PIN，并设置 PUK（离线保存）。
- FIDO2 PIN 锁定后重置会清除 credential；用户必须已有助记词恢复路径。
- 不要把 PUK 与 PIN 存在同一设备或同一密码管理器条目。

### 5.3 支付 PIN 因子

- 只在解锁时输入；不保存 PIN，不保存 PIN 哈希。
- Argon2id 输出直接拼入 HKDF；错误 PIN 表现为 AEAD 解密失败。
- 最低 8 位；建议字母数字混合；不允许与锁屏密码、YubiKey PIN 相同。
- UI 层限制连续错误次数并加入指数退避；是否擦除钱包由用户显式选择，不要默认启用。
- 键盘使用安全输入，关闭自动更正、联想、剪贴板；禁止屏幕截图。

---

## 6. 请求协议与传输

### 6.1 配对

首次配对流程：

1. Phone A 生成身份密钥对（默认 P-256 ECDSA，存放在系统安全存储；若平台支持也可用 Ed25519）。
2. Phone B 生成身份密钥对（P-256 ECDSA，存放于 Keystore / Secure Enclave）。
3. Phone B 显示含自身公钥、名称、配对指纹的二维码；Phone A 扫描。
4. Phone A 显示含自身公钥、配对指纹的二维码；Phone B 扫描并人工确认指纹一致。
5. 双方保存对方公钥与配对记录；后续请求必须由已配对身份签名。
6. Phone B 生成并导出 watch-only 描述（`walletId`、账户路径 / 地址、已启用链，可选 xpub），由 Phone A 扫描并验证 `sigB`。
7. Phone A 只把 watch-only 描述用于余额展示与交易组装，不能作为签名权限；xpub 会暴露该账户全部派生地址，导出时必须提示隐私影响。

配对指纹：对双方公钥的 SHA-256 做 Base32 / 词表编码，至少 8 位可读字符，必须在两端设备上人工核对。

协议 schema 见 [protocol.md](protocol.md) 与 `docs/protocol/*.schema.json`。

### 6.2 请求格式

线上格式使用确定性 CBOR（RFC 8949 deterministic encoding）；以下为等价 JSON 示例：

```json
{
  "v": 1,
  "requestId": "7f3a9c2e-3b1d-4f6a-9c2e-1a2b3c4d5e6f",
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "account": {
    "index": 0,
    "path": "m/44'/60'/0'/0/0",
    "address": "0x1111111111111111111111111111111111111111"
  },
  "chainId": 1,
  "createdAt": 1730000000,
  "expiresAt": 1730000300,
  "kind": "transaction",
  "source": {
    "type": "viewer",
    "name": "Phone A"
  },
  "tx": {
    "type": 2,
    "nonce": 12,
    "to": "0x2222222222222222222222222222222222222222",
    "value": "1000000000000000",
    "gas": "21000",
    "maxFeePerGas": "30000000000",
    "maxPriorityFeePerGas": "1000000000",
    "data": "0x",
    "accessList": []
  },
  "typedData": null,
  "message": null,
  "viewerSummary": {
    "action": "send ETH",
    "to": "0x2222222222222222222222222222222222222222",
    "value": "0.001"
  },
  "sigA": "p256:base64url..."
}
```

**字段约束：**

| 字段 | 约束 |
|---|---|
| `v` | 固定为 1；未知版本拒绝 |
| `requestId` | 128-bit 随机值，UUID/hex；去重，防重放 |
| `walletId` | 必须匹配签名端已保存的信封；不存在则拒绝 |
| `account.index` / `account.path` | 账户索引与派生路径；签名端按此派生地址 |
| `account.address` | 派生结果必须与它一致；不一致返回 `ACCOUNT_MISMATCH` |
| `chainId` | 必须在签名端白名单内；输出与签名必须绑定 |
| `createdAt` / `expiresAt` | 签名端本地时钟校验；默认最长有效期 300 秒 |
| `kind` | `transaction` / `typedData` / `message`；保留 `batch` 到 v2 |
| `source` | `viewer` / `dapp` / `system`；dApp 必填 `origin` 与 `method`，且来源仅作为未验证声明展示 |
| `tx` | `kind=transaction` 时必填；仅接受已实现且已验证的交易类型 |
| `typedData` | `kind=typedData` 时必填；展示与签名走独立路径 |
| `message` | `kind=message` 时必填；`messageFormat` 为 `utf8` 或 `hex` |
| `viewerSummary` | 不可信，仅作交叉比对；不一致时拒签或高亮告警 |
| `sigA` | P-256 ECDSA（或 Ed25519）签名，覆盖去除 `sigA` 后的请求规范编码 |

完整字段定义、错误码、拒绝响应与 schema 见 [protocol.md](protocol.md) 和 `docs/protocol/sign-request.schema.json`。

**签名域分离：**

```
msgA = SHA-256("kp-wallet/request/v1" || canonical_cbor(request_without_sigA))
sigA = ECDSA_P256(phoneA_identity_priv, msgA)
```

### 6.3 传输方式

**二维码（离线模式）：**

- 使用 UR / bc-ur 多帧动画二维码；载荷为 CBOR。
- 可选隐私加密：Phone A 用 Phone B 的静态 P-256 公钥做 ECIES（临时 P-256 ECDH + HKDF-SHA256 + AES-256-GCM）；无论是否加密，都必须带 `sigA`。
- Phone B 扫入后校验签名、解密、解析、展示。
- Phone B 返回签名结果二维码，Phone A 扫回后校验并广播。

**BLE（便捷模式）：**

- 使用自定义 GATT 服务；建议 Noise 框架（如 `Noise_XX_25519_ChaChaPoly_SHA256`）或等价方案。
- 配对阶段交换的身份公钥为 P-256；BLE 会话的临时密钥为 X25519。
- 会话密钥由临时 ECDH 与配对身份绑定，HKDF-SHA256 派生双向 AEAD 密钥。
- 请求与响应仍在应用层签名，BLE 链路加密只是第二层保护。
- 分片：协商 MTU 517，单帧负载不超过 180 字节；带序列号和总长度，接收端做超时与重组上限（最大 64 KiB）。
- 一次交易一个会话；完成后断开并丢弃会话密钥。
- 蓝牙模块（如 ESP32 桥）只作为不可信管道，不能看到明文 seed；桥接固件不实现解密功能。

**NFC：**

- 仅用于 Phone B ↔ YubiKey（PIV / CTAP2 over ISO 7816）。
- 不建议手机之间用 NFC 传交易；Android Beam 已废弃，iOS 限制多。
- 外置 NFC 读卡器只作为 APDU 通道，不下发密钥。

**同机 Local Transport：**

- 主 App 与签名端安装在同一设备时，可用系统 IPC 取代 QR / BLE；
- 请求 / 响应协议与 `sigA` / `sigB` 校验不变；
- Android 使用显式 Activity + 签名级权限；iOS 使用 App Group + Universal Link；
- 详见 [local-transport.md](../../docs/local-transport.md)。

### 6.4 响应格式

响应有 `signed` 与 `rejected` 两种状态；所有响应都带 `requestId` 与 `sigB`。

**成功：**

```json
{
  "v": 1,
  "requestId": "7f3a9c2e-3b1d-4f6a-9c2e-1a2b3c4d5e6f",
  "status": "signed",
  "result": {
    "kind": "transaction",
    "signedTx": "0x02f8...",
    "txHash": "0x...",
    "signerAddress": "0x1111111111111111111111111111111111111111"
  },
  "yubikeyAttestation": {
    "type": "piv-9c-p256",
    "digest": "base64...",
    "signature": "base64..."
  },
  "sigB": "p256:base64url..."
}
```

- `result.kind=transaction`：`signedTx` 为已签名交易原始字节的十六进制，`txHash` 为交易哈希。
- `result.kind=typedData` / `message`：`result` 使用 `signature` 字段，`signerAddress` 仍必须存在。
- `signerAddress` 必须与签名端按 `walletId + account` 推导的地址一致；展示端也要验证。
- `yubikeyAttestation` 可选：YubiKey PIV 9C 对 `SHA-256("kp-tx-auth-v1" || chainId || txHash || requestId)` 的 P-256 签名，用于审计证明物理触摸；不进入链上交易。
- `sigB` 为 Phone B 身份密钥对响应的签名；Phone A 验证响应确实来自已配对签名端。

**拒绝：**

```json
{
  "v": 1,
  "requestId": "7f3a9c2e-3b1d-4f6a-9c2e-1a2b3c4d5e6f",
  "status": "rejected",
  "reasonCode": "USER_REJECTED",
  "reason": "用户拒绝",
  "sigB": "p256:base64url..."
}
```

- 拒绝响应同样带 `sigB`，不能只依赖传输层报告失败。
- 常用 `reasonCode`：`USER_REJECTED`、`REQUEST_EXPIRED`、`REQUEST_REPLAY`、`WALLET_UNKNOWN`、`ACCOUNT_MISMATCH`、`SUMMARY_MISMATCH`、`UNSUPPORTED_CHAIN`、`UNSUPPORTED_TX_TYPE`、`UNSUPPORTED_METHOD`、`AUTH_FAILED`、`HARDWARE_UNAVAILABLE`、`BLIND_SIGN_DISABLED`、`POLICY_REJECTED`。
- 完整错误码见 [protocol.md](protocol.md) 与 `docs/protocol/sign-response.schema.json`。

---

## 7. 请求校验与签名流程

### 7.1 接收请求后的校验

签名端按以下顺序执行，任何一步失败立即中止：

1. 解析 CBOR，限制最大尺寸（默认 64 KiB），拒绝尾随数据。
2. 校验 `v == 1`、schema 字段完整、无未知关键字段。
3. 查配对表，验证 `sigA` 与 Phone A 身份公钥。
4. 校验 `requestId` 未使用、`expiresAt` 未过期（默认 300 秒）、`createdAt` 在合理时钟偏差内。
5. 按 `walletId` 找到对应信封；按 `account.index` / `account.path` 派生地址，必须等于 `account.address`；不匹配返回 `ACCOUNT_MISMATCH`。
6. 校验 `chainId` 在白名单中。
7. 校验 `kind` 与 `source`；dApp 请求的 `origin` / `method` 只作为未验证声明展示；`from` 若存在必须等于 `account.address`。
8. 按 `kind` 解码 `tx` / `typedData` / `message`；未知交易类型、未知 selector、未知 method 直接拒绝。
9. 独立计算交易字段和展示信息；不得用 `viewerSummary` 代替解析结果。
10. 如果 `viewerSummary` 与解析结果不一致：返回 `SUMMARY_MISMATCH` 并拒签。
11. 进入人工确认与因子解锁阶段。
12. 用户拒绝、认证失败或策略拒绝时，返回带 `reasonCode` 与 `sigB` 的拒绝响应。

### 7.2 交易解析与展示规则

**普通交易（type 0 / 1 / 2）：**

- 必须展示：chainId、nonce、to 完整地址、value、gas limit、maxFeePerGas、maxPriorityFeePerGas、data。
- `to` 为完整 42 字符地址 + EIP-55 校验和；同时显示地址簿标签（如果签名端本地地址簿有匹配）。
- 计算并显示最大手续费：`gas * maxFeePerGas`；显示总支出：`value + 最大手续费`。
- 签名端不使用展示端提供的地址簿；地址簿保存在签名端本地。
- 余额、余额是否足够由展示端提供；签名端只提示「未验证余额」，不作为签名依据。

**ERC-20 调用：**

- 识别常见 selector：
  - `0xa9059cbb` transfer(address,uint256)
  - `0x23b872dd` transferFrom(address,address,uint256)
  - `0x095ea7b3` approve(address,uint256)
  - `0x39509351` increaseAllowance(address,uint256)
  - `0xd505accf` permit(...) 等 EIP-2612 授权
- 展示 token 合约地址、token 符号与 decimals（来自本地 token 列表；未知 token 显示合约地址和原始数值）。
- `approve` / `permit` 必须显示 spender 完整地址、额度、过期时间（如有）；无限额度用明确警示并要求额外确认。
- 未知 selector、未知合约或无法解码的 calldata：显示完整 data hex，进入「盲签」流程；默认拒绝盲签，需用户显式开启并有明显警告。

**EIP-712 typed data：**

- 展示 domain 的 name、version、chainId、verifyingContract。
- 展示主要字段；对 Permit、Permit2、批量授权等高风险结构，展示 spender、amount、deadline、nonce。
- 不接受展示端生成的「摘要说明」；签名端自己解析类型和值。

**显示禁止事项：**

- 不截断地址为仅显示前后 4 位；完整地址必须可见。
- 不用展示端提供的 ENS 名称替代地址展示；ENS 解析结果必须来自签名端可信来源，且仍显示解析后的完整地址。
- 不把 `viewerSummary` 当作最终确认内容。

### 7.3 解锁与签名

**Mode A：**

1. 用户确认交易字段。
2. 触发 TEE 密钥操作；系统弹出锁屏凭证认证。
3. 认证通过后取得 `k_tee`。
4. 用户输入支付 PIN → Argon2id → `k_pin`。
5. HKDF 得到 `KEK_A`。
6. AEAD 解密 seed 信封。
7. BIP32 派生 secp256k1 私钥。
8. 构造待签交易，哈希，签名。
9. 清理内存；返回签名结果。

**Mode B：**

1. 用户确认交易字段。
2. 通过 NFC 调用 YubiKey；YubiKey 验证 FIDO2 PIN，用户触摸，返回 `k_hw`。
3. 用户输入支付 PIN → Argon2id → `k_pin`。
4. HKDF 得到 `KEK_B`。
5. AEAD 解密 seed 信封。
6. BIP32 派生并签名。
7. 清理内存；返回签名结果。

**签名参数：**

- EIP-1559：`type=2`，字段 `chainId`、`nonce`、`maxPriorityFeePerGas`、`maxFeePerGas`、`gasLimit`、`to`、`value`、`data`、`accessList`。
- 签名哈希按 EIP-2718 类型化交易规则构造；legacy 使用 EIP-155。
- 使用 libsecp256k1 的确定性 nonce；low-S。
- 如果签名失败或硬件中断，不返回部分签名，状态回到锁定。
- 如果用户取消，记录无敏感信息的审计事件（requestId、时间、结果），不记录交易内容以外的隐私数据。

### 7.4 失败处理

| 失败点 | 行为 |
|---|---|
| 请求签名无效 | 丢弃，不提示交易细节 |
| 请求过期 / 重放 | 丢弃，记录 requestId 已拒绝 |
| chainId 不在白名单 | 拒绝 |
| 交易类型未知 / calldata 无法解码 | 默认拒绝；进入显式盲签流程需额外确认 |
| viewerSummary 与解析不一致 | 拒签并提示 |
| TEE 认证失败 | 终止，回到锁定 |
| YubiKey 未连接 / 触摸取消 / PIN 错误 | 终止，按 YubiKey 重试策略处理 |
| AEAD 解密失败 | 终止；不重试错误 PIN 以外的猜测 |
| 信封损坏 / 版本不支持 | 进入恢复流程；不覆盖旧文件 |
| 签名过程中 App 被杀 | 不返回签名；启动时检测并清理临时状态 |

---

## 8. 可选扩展：PIV 9C P-256 智能账户签名

如果希望私钥完全不进入手机内存，可使用 ERC-4337 智能账户：

```
account address = CREATE2(factory, salt, initialOwner)
signing key    = YubiKey PIV 9C P-256
```

**PIV 9C 直签方案：**

```
digest = SHA-256("kp-aa/v1" || chainId || entryPoint || userOpHash)
sig    = YubiKey PIV 9C SIGN(digest)     // PIV PIN + 触摸
```

- 账户合约的 `validateUserOp` 验证 digest 与 P-256 签名（r, s）。
- 链上需要 P-256 预编译（RIP-7212 / EIP-7951，按目标链确认）或经过审计的 Solidity 验证器。
- 账户合约校验 EntryPoint、sender、nonce、chainId 与签名域分离。
- 实现 EIP-1271 `isValidSignature`，用于 dApp 对合约钱包的签名验证。
- 建议多 signer：主 YubiKey + 备份 YubiKey + guardian；部署时配置恢复，避免 counterfactual 账户在部署前丢失 signer 导致资金锁死。
- 给 Phone A 的 session key 使用 P-256（可存放在 Phone A 的 TEE），链上策略限制额度、目标地址和有效期；大额操作仍由 Phone B + YubiKey 完成。

**WebAuthn 方案：**

- 使用 FIDO2 passkey（ES256），验证 authenticatorData、clientDataJSON、challenge、origin/rpId、UP/UV flag。
- 可注册多把 passkey；链上解析 clientDataJSON 和 base64url 成本更高，需使用经过审计的 WebAuthn 验证器。

**注意：**

- 智能账户地址不是 EOA，部分 dApp 兼容性有限；
- 手机屏幕仍是展示信任的瓶颈，YubiKey 没有屏幕；
- P-256 签名方案与 EOA 的 secp256k1 方案并存，作为独立账户模式，不改动 Mode A/B 的信封格式。

---

## 9. 状态机与生命周期

```
UNINITIALIZED
      │ setup：生成/导入 seed、确认助记词、创建因子、写入信封
      ▼
   LOCKED ◀──────────────────────────────────────┐
      │ unlock：系统认证 + YubiKey + 支付 PIN      │ timeout / 后台 / 锁屏
      ▼                                           │ / 手动锁定
  UNLOCKED ── request ──▶ SIGNING ── 完成 ────────┘
```

**状态规则：**

- `UNINITIALIZED`：无信封、无 TEE 密钥；允许创建或恢复钱包。
- `SETUP`：生成 seed 后必须显示助记词并确认用户已抄录；未确认不得写入正式信封。
- `LOCKED`：信封已存在，seed / KEK 不在内存。
- `UNLOCKED`：seed 在受保护内存中；默认 60 秒超时后清零并回到 `LOCKED`。
- `SIGNING`：接收请求、解析、展示、解锁、签名；中途取消或失败直接回到 `LOCKED`。
- 应用进入后台、锁屏、用户手动锁定、多次认证失败、YubiKey 断开、系统时钟跳变均触发锁定。
- 不允许在旧信封不可读时静默生成新 TEE 密钥并覆盖；必须进入恢复流程。

### 9.1 恢复与生命周期流程

**助记词恢复**

- 在 `UNINITIALIZED` 状态输入 24 词，校验 BIP39 checksum，重新创建因子并加密新的信封。
- 恢复时可选择 Mode A 或 Mode B；旧信封不会被解密，旧设备上的信封应单独擦除。
- 恢复后重新配对 Phone A，并重新导出 watch-only 描述。

**忘记支付 PIN**

- 不提供绕过支付 PIN 的解密入口，也不保存 PIN 提示问题。
- 只能使用助记词恢复；旧信封中的 seed 不可再解密。
- UI 必须明确提示：忘记支付 PIN 等于放弃旧信封，重新恢复后地址不变但需要重新配置因子与配对。

**丢失 YubiKey**

- Mode B：若配置了第二把 YubiKey 的第二份信封，使用第二把 YubiKey 解锁；否则助记词恢复。
- PIV PIN 被锁可使用 PUK 解锁（需预先设置并离线保存 PUK）；FIDO2 PIN 锁定 / 重置可能清除 credential，不能依赖它恢复。
- 旧 YubiKey 丢失后，如果担心旧信封副本 + PIN 泄露，应迁移到新 seed（新地址）。

**丢失手机 / 换机**

- Mode A：信封与设备 TEE 密钥绑定，无法迁移；必须使用助记词在新设备恢复。旧设备上的信封应尽可能擦除。
- Mode B：未绑定 TEE 的信封可导入新手机，用 YubiKey + 支付 PIN 解密；若信封为混合模式，仍需助记词。
- 换机后重新配对 Phone A、重新导出 watch-only，并更新已启用的链列表。

**第二把 YubiKey 信封**

- 用当前因子解出 seed；在第二把 YubiKey 上创建新的 FIDO2 credential；使用独立 `salt_pin` / `salt_kek` 与新的信封保存同一 seed / 同一账户地址。
- 两份信封分别指向不同的 YubiKey credential；不要共用同一份信封文件。
- 创建后必须实际解锁测试并做一次签名测试；在 UI 中标记「备用硬件已验证」。

**模式迁移**

- 用旧模式因子解出 seed；
- 生成新的 salts，按新模式重新派生 KEK 并加密新信封；
- 原子替换信封，删除旧信封；
- 如果旧模式或旧密钥存在泄露风险，旧副本仍可能被解密，应更换 seed / 地址，而不是只迁移信封。

**Mode B 信封导出 / 导入**

- 仅未绑定 TEE 的 Mode B 信封可导出；导出文件本身是 AEAD 密文。
- 导入时必须验证 schema / 版本，提示需要 YubiKey + 支付 PIN 才能解密。
- 导出 / 导入不得包含支付 PIN、YubiKey PIN 或 PUK。

**备份验证与恢复演练**

- Setup 后强制做一次助记词抽查。
- 定期按用户选择做恢复抽检：输入助记词派生并比对地址，不保存明文。
- 备份状态在首页显示：`已验证` / `未验证`；未验证时签名前持续提醒。

**删除钱包 / 擦除**

- 删除信封需要支付 PIN 或系统认证确认。
- 同时清理 TEE 密钥 alias（如果该 alias 仅用于该钱包）、配对记录、watch-only 缓存、活动记录；
- YubiKey 上的 FIDO2 credential 通过 credential management 删除或重置；PIV 密钥按需销毁。
- UI 必须提示：已导出的信封副本、纸质助记词和旧设备备份不会被远程擦除。

---

## 10. 模块边界与接口

| 模块 | 职责 | 输入 / 输出 | 关键错误 |
|---|---|---|---|
| `TransportListener` | 接收二维码 / BLE 载荷 | bytes → 请求消息 | 超长、分片超时、格式错误 |
| `PairingStore` | 保存已配对身份公钥与指纹 | 身份记录 | 未配对、指纹不匹配 |
| `RequestVerifier` | 校验版本、签名、过期、chainId、重放 | 请求 → 已校验请求 | 签名无效、过期、重放 |
| `TxDecoder` | 解码 type 0/1/2、EIP-712、ERC-20 | 原始交易 → 字段结构 | 未知类型、数据截断 |
| `ApprovalPresenter` | 展示交易、风险提示、确认 | 字段结构 → 用户确认/取消 | 不一致、盲签未启用 |
| `FactorOrchestrator` | 编排 TEE / YubiKey / PIN | mode → 因子输出 | 认证失败、因子缺失 |
| `TeeFactor` | Keystore / Secure Enclave 操作 | 标签 → 32 字节 | 未授权、密钥失效 |
| `YubiKeyFactor` | FIDO2 hmac-secret / PIV 解密 | salt → 32 字节 | 卡片未连接、PIN 错误 |
| `PinFactor` | Argon2id 派生 | PIN → 32 字节 | 解密失败 |
| `EnvelopeCodec` | AEAD 封装 / 解封与 AAD | 信封 + KEK → seed | 认证失败、版本不支持 |
| `WalletStore` | 本地原子读写 | 信封 | IO 错误、损坏 |
| `SeedVault` | BIP32 派生、签名、清零 | seed + 交易 → 签名 | 签名失败 |
| `RecoveryService` | 助记词、模式迁移、备份导入 | seed 输入 / 导出 | 校验失败 |
| `PolicyEngine` | 自动锁定、重试限制、模式降级拒绝 | 策略配置 | 策略冲突 |
| `AuditLog` | 记录 requestId、时间、结果 | 事件 | 不记录 seed/PIN |

**推荐内部接口：**

```
FactorProvider::derive(FactorContext) -> Result<Zeroizing<[u8; 32]>, FactorError>
FactorContext { wallet_id, purpose: Unlock | Sign, salt, info }
```

- `derive` 内部不得返回可打印的调试字符串。
- `purpose` 可用于未来区分解锁与授权签名的策略。
- 因子组合顺序固定为：按 mode 的 HKDF `info` 决定 `ikm` 拼接顺序，禁止动态传入 `info`。

---

## 11. 存储与内存安全

### 11.1 存储

- Android：`noBackupFilesDir` 或 app-private 文件目录；`android:allowBackup="false"` 或 backup rules 排除信封。
- iOS：Application Support，必要时设置 `isExcludedFromBackup`；Data Protection 类优先 `NSFileProtectionComplete`。
- 不写 external storage、SharedPreferences、UserDefaults、剪贴板、日志、通知。
- 文件权限仅当前 App 可读；写入使用临时文件 + `fsync` + `rename`。
- Mode B 需要备份时，由用户显式导出信封文件；Mode A 的信封与设备绑定，不导出。

### 11.2 内存

- 使用 Rust / C++ 原生层处理密钥材料；避免在托管堆中复制 seed。
- 所有密钥材料使用 `Zeroizing` 或显式 `zeroize`；签名后立即清理。
- 关闭 core dump、调试日志、崩溃转储；Android 可用 `prctl(PR_SET_DUMPABLE, 0)` 等 best-effort 手段。
- 签名界面启用 `FLAG_SECURE`（Android）或等价防截图机制；PIN 输入不进入系统输入法历史。
- 关闭或限制后台快照、通知预览中的敏感内容。

### 11.3 App 完整性

- 保持发布签名证书稳定；升级签名必须与安装包一致。
- 签名端建议禁用不必要的网络权限（Android 可完全不申请 `INTERNET`）；如必须联网，默认关闭，仅在显式操作时启用。
- 使用可复现构建、依赖锁定、最小依赖；发布前核查第三方库。
- 检测 root / 越狱仅作为提示，不宣称能防御运行时攻击。

### 11.4 运行时安全加固

**Android：**

- 所有敏感页面启用 `FLAG_SECURE`；可用的 API 上启用 `setHideOverlayWindows(true)`（API 31+）和 `setRecentsScreenshotEnabled(false)`（API 33+）。
- 对交易确认、PIN 输入、NFC 贴卡、助记词显示控件启用 `filterTouchesWhenObscured`，防止悬浮窗遮挡点击 / tapjacking。
- 通过 `BiometricPrompt` + `CryptoObject` 绑定认证；不要用普通应用弹窗替代系统设备凭证认证。
- 校验 Keystore Key Attestation：证书链、`attestationSecurityLevel`、`RootOfTrust`；拒绝软件密钥 / 模拟器。
- 处理 `KeyPermanentlyInvalidatedException`：进入恢复流程，不静默重建密钥覆盖信封。

**iOS：**

- 检测屏幕录制 / 截图状态（可用系统 API 检测到捕获时遮罩敏感页面）；App 切换器快照中隐藏敏感内容。
- Secure Enclave 密钥使用 `SecAccessControl` 设备凭证约束；Keychain 项使用 `ThisDeviceOnly`；钱包重置时显式清理。
- 应用进入后台时遮罩 / 清除内存中的 seed；不要在通知或 Widget 中显示交易细节。

**无障碍与输入：**

- 支付 PIN 页面使用自绘安全键盘，不经过系统输入法；
- 评估无障碍服务对 PIN 页面的读取风险：可以提供受控替代输入，但需在发布说明中记录策略；检测到高风险无障碍 / 悬浮窗权限时提示用户；
- 禁止通过剪贴板传递助记词、私钥、支付 PIN。

**时钟与重放：**

- 本地时钟可被用户修改，`expiresAt` 只能作为辅助检查；必须同时使用 `requestId` 去重与钱包 / 账户绑定。
- 系统时钟跳变、后台恢复、设备重启后重新校验当前状态；不要用单调时钟做跨重启的过期判断。

**内存与日志：**

- seed、KEK、私钥只在原生层短暂存在；使用后清零；
- 禁止调试日志、崩溃上报中的密钥 / 地址 / 交易详情；如启用崩溃收集，必须做字段白名单；
- 禁用 core dump；Android 使用 `prctl(PR_SET_DUMPABLE, 0)` 等 best-effort 手段。

**App 更新与供应链：**

- 更新包必须签名校验；拒绝降级到旧版本；
- 依赖锁定、SBOM、可复现构建；不在运行时下载代码或链上脚本；
- 第三方库变动需重新做依赖审计和解码器回归测试。

---

## 12. 威胁模型

| 场景 | Mode A（TEE + 锁屏 + PIN） | Mode B（YubiKey + PIN） |
|---|---|---|
| 攻击者只有密文 | 无 TEE 因子，不可解密 | 无 YubiKey，不可解密 |
| 手机锁定，无锁屏凭证 | TEE 密钥不可用，失败 | 本来就不能解锁（缺 YubiKey + PIN） |
| 手机丢失且攻击者知道锁屏密码 | 可取 TEE 因子，仍需支付 PIN；Argon2id 提高离线成本 | 缺 YubiKey，不能解密 |
| 攻击者只有 YubiKey | 不适用 | 缺 FIDO2/PIV PIN、触摸和支付 PIN，不能解密 |
| 手机 + YubiKey，无任何 PIN | Mode A 不涉及 YubiKey | YubiKey PIN 与支付 PIN 均缺失 |
| 恶意 App / root / 悬浮窗 | TEE 保护密钥，不保护 UI 和运行时内存；可诱导签名或伪造显示 | 每次需触摸 YubiKey，但仍可伪造手机屏幕显示 |
| BLE 中间人 | 会话加密 + 应用层签名；无法篡改 | 同左 |
| 二维码被替换 | 请求签名 + 可选 ECIES；验证失败 | 同左 |
| 请求重放 / 跨链 | requestId、expiry、chainId + 交易 nonce | 同左 |
| 信封头篡改 / 模式降级 | AAD 认证失败 | 同左 |
| 供应链 / 恶意更新 | 可复现构建、签名校验、公钥固定 | 同左 |
| 设备丢失 / 换机 | 密文不可迁移，助记词恢复 | 密文可备份，YubiKey + 支付 PIN；YubiKey 丢失靠助记词 |
| 屏幕显示被伪造 | 高价值需独立可信屏幕 / 硬件钱包 | 同左 |
| 旧信封副本 | PIN 修改后旧副本仍可用旧 PIN 解密；如 PIN 泄露需更换 seed | 同理；YubiKey 丢失后旧信封 + YubiKey 仍可能被解密，需评估 |

---

## 13. 测试计划

### 13.1 密码学测试向量

- Argon2id 参数编码、HKDF 输入拼接、info 域分离。
- AES-256-GCM / XChaCha20-Poly1305 加解密与 AAD 篡改。
- BIP39 24 词 → seed；BIP32 路径派生；地址推导。
- EIP-1559 交易编码、EIP-155 签名哈希、low-S、RFC6979。
- P-256 验签（智能账户扩展）使用已知测试向量。
- FIDO2 `hmac-secret` 固定 salt 输出一致性。

### 13.2 平台测试

- Android StrongBox 可用 / 不可用设备；`DEVICE_CREDENTIAL` 认证提示；CryptoObject 行为。
- iOS Secure Enclave 密钥、passcode 提示、备份与换机行为。
- YubiKey NFC：贴卡识别、触摸提示、PIN 错误、卡片移除、FIDO2 / PIV 切换。
- 不同手机型号的 NFC 天线位置、BLE MTU、后台限制。

### 13.3 功能与故障注入

| 测试 | 预期 |
|---|---|
| 错误支付 PIN | AEAD 失败、延迟、不泄露因子 |
| 移除锁屏密码 | Mode A 拒绝解锁 |
| 更换锁屏密码 | 设备凭证认证密钥继续可用（按平台验证） |
| 指纹变更 / 生物识别失效 | 设备凭证不受影响；生物识别绑定需提示恢复 |
| YubiKey 不存在 | 无法解锁；不生成新 TEE 密钥或新信封 |
| YubiKey PIN 连续错误 | 按 YubiKey 硬件重试策略锁定，提示恢复 |
| 信封头 / mode / AAD 修改 | AEAD 认证失败 |
| 信封原子写中断 | 旧信封或新信封完整保留 |
| 卸载重装 | TEE 密钥丢失，进入助记词恢复 |
| Mode B 备份导入新手机 | 成功解密与签名 |
| Mode A 备份导入新手机 | 失败并提示助记词恢复 |
| 修改支付 PIN | 新信封可解密；提示旧副本风险 |
| 请求重放 | 拒绝 |
| walletId 不存在 | 拒绝，返回 `WALLET_UNKNOWN` |
| account.address 与派生不一致 | 拒绝，返回 `ACCOUNT_MISMATCH` |
| dApp source 缺少 origin / method | 拒绝，返回 `REQUEST_INVALID` |
| 用户主动拒绝 | 返回带 `sigB` 的拒绝响应 |
| watch-only 导出 | 地址 / 链正确；xpub 导出有隐私提示 |
| viewerSummary 篡改 | 拒签或高亮不一致并拒绝 |
| 未知 selector / 盲签 | 默认拒绝，显式开启后仍显示完整风险 |
| 签名中途 App 被杀 | 不产生部分签名；重启后锁定 |

### 13.4 恢复演练

- 使用助记词在全新安装的签名端恢复地址并签名。
- 使用第二把 YubiKey 的信封恢复。
- YubiKey 丢失 / 重置后的恢复流程。
- 旧信封副本清理检查。

---

## 14. 实施顺序

| 阶段 | 内容 | 交付物 |
|---|---|---|
| 0 | 硬件能力验证 | YubiKey FIDO2 hmac-secret、PIV 9D RSA、NFC SDK、StrongBox/SE 测试报告 |
| 1 | Mode B MVP | 信封加解密、Argon2id、YubiKey hmac-secret 解锁、secp256k1 签名、二维码请求/响应 |
| 2 | 交易验证层 | 交易解码、ERC-20/EIP-712 解析、展示规则、盲签防护、请求签名校验 |
| 3 | Mode A | Android Keystore/StrongBox + DEVICE_CREDENTIAL；iOS Secure Enclave + passcode；attestation |
| 4 | BLE 与恢复 | Noise 会话、配对、分片、备份 / 导入、第二把 YubiKey、助记词恢复流程 |
| 5 | 加固与审计 | 内存清零、防截屏、依赖审计、故障注入、代码审计 |
| 6（可选） | 智能账户 | PIV 9C P-256 UserOp 签名、账户合约、P-256 预编译 / 验证器、session key |

---

## 15. 默认参数与常量

| 项 | 默认值 |
|---|---|
| BIP39 | 24 词，256 bit 熵 |
| 派生路径 | `m/44'/60'/0'/0/0` |
| Argon2id | m=131072 KiB, t=3, p=1（目标机型实测调整） |
| 支付 PIN | 最低 8 位，建议字母数字混合 |
| AEAD | AES-256-GCM，12 字节 nonce，16 字节 tag（备选 XChaCha20-Poly1305） |
| HKDF | HKDF-SHA256，32 字节输出 |
| Mode A info | `kp-wallet/kek/a/v1` |
| Mode B info | `kp-wallet/kek/b/v1` |
| 混合 info | `kp-wallet/kek/ab/v1` |
| TEE 标签 | `kp-wallet/tee/v1` |
| FIDO2 salt | 32 字节固定随机值 |
| 请求有效期 | 300 秒 |
| 最大请求尺寸 | 64 KiB |
| BLE 分片负载 | ≤180 字节；MTU 目标 517 |
| 自动锁定 | 60 秒 |
| FIDO2 AID | `A0 00 00 06 47 2F 00 01` |
| PIV AID | `A0 00 00 03 08 00 00 10 00 01 00` |
| 配对指纹 | SHA-256 双方公钥，≥8 位可读字符 |
| YubiKey 触摸策略 | FIDO2 用户存在必选；PIV 9C/9D touch policy `always` |

---

## 16. 附录：实现检查清单

**初始化：**

- [ ] 生成 24 词助记词，显示一次，用户确认抄录。
- [ ] 设置支付 PIN，确保与锁屏密码、YubiKey PIN 不同。
- [ ] Mode A：创建 StrongBox/SE 密钥，启用逐次设备凭证认证；验证 attestation。
- [ ] Mode B：创建 FIDO2 credential（启用 hmac-secret），设置 PIN；或配置 PIV 9D RSA-2048。
- [ ] 计算 KEK、加密 seed、原子写入信封。
- [ ] 验证信封能被当前因子解密。
- [ ] 配对的 Phone A 公钥确认并保存。
- [ ] 配对后导出 watch-only 描述，Phone A 验证 `sigB` 并正确显示地址 / 链。

**每次签名前：**

- [ ] 校验请求版本、身份签名、requestId、过期时间、chainId。
- [ ] 按 `walletId` 找到信封，按 `account.path` 派生地址并与 `account.address` 比对。
- [ ] 独立解析交易与 calldata；不信任 viewerSummary。
- [ ] 显示完整地址、金额、手续费、合约、spender、额度与警告。
- [ ] 系统认证 / YubiKey PIN + 触摸 / 支付 PIN 全部通过。
- [ ] 解密后核对地址与预期一致。

**每次签名后：**

- [ ] 清零 seed、KEK、私钥、临时缓冲。
- [ ] 返回签名并校验响应；不返回任何私钥材料。
- [ ] 记录无敏感的审计事件；自动锁定。

**发布前：**

- [ ] 关闭备份或确保信封不参与自动备份。
- [ ] 验证发布签名、依赖锁定、无调试日志。
- [ ] 测试错误 PIN、移除锁屏、YubiKey 丢失、换机恢复、请求重放、信封篡改。
- [ ] 代码审计与密钥存储实现复核。
