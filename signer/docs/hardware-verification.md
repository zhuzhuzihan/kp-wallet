# 签名端硬件能力验证计划

- 版本：0.1
- 日期：2026-12-17
- 目的：在编码前验证 YubiKey 5 NFC、Android StrongBox、iOS Secure Enclave 的关键能力，避免基于未验证假设设计
- 关联文档：[签名端实现文档](signer-implementation.md)

---

## 1. 验证目标

| ID | 能力 | 通过标准 |
|---|---|---|
| HW-01 | YubiKey FIDO2 `hmac-secret` over NFC（Android） | 创建 credential 成功；GetAssertion 需要 FIDO2 PIN + 触摸；同一 salt 两次输出一致；返回 32 字节 |
| HW-02 | YubiKey FIDO2 `hmac-secret` over NFC（iOS） | 同上；Core NFC / Yubico SDK 可用；PIN 输入与触摸提示明确 |
| HW-03 | YubiKey FIDO2 PIN 策略 | 错误 PIN 重试计数、锁定、重置后 credential 清除；行为与文档一致 |
| HW-04 | YubiKey PIV 9D RSA-2048 OAEP | 生成密钥；加密 32 字节 shard；NFC 解密返回同一 shard；touch / PIN 策略生效 |
| HW-05 | YubiKey PIV PIN / PUK | 3 次 PIN 错误锁定；PUK 解锁；重置与 PIN 修改流程可执行 |
| HW-06 | YubiKey PIV 9C P-256（可选） | 生成密钥；签名；验证签名；touch policy `ALWAYS` 生效 |
| HW-07 | Android StrongBox HMAC / AES 包装 | HMAC 输出稳定；不支持 HMAC 时 AES-GCM 包装 `k_tee` 可用；认证绑定生效 |
| HW-08 | Android `DEVICE_CREDENTIAL` + CryptoObject | API 30+ 目标机型上每次使用弹出锁屏凭证认证；无缓存窗口；厂商 ROM 行为记录 |
| HW-09 | Android Key Attestation | 能验证证书链与安全等级；模拟器 / 软件密钥可被识别 |
| HW-10 | iOS Secure Enclave P-256 ECDH | 固定公钥 ECDH 输出稳定；`SecAccessControl` 设备凭证约束生效；返回一致 |
| HW-11 | iOS Secure Enclave 生命周期 | 卸载 / 重装、换机、iCloud 备份恢复后密钥状态符合预期 |
| HW-12 | NFC 物理交互 | 目标机型贴卡成功率、识别位置、手机壳影响、重复贴卡流程 |
| HW-13 | BLE MTU / 吞吐 | 目标机型协商 MTU 517、分片传输 1 KB 请求 / 响应、超时与重连 |
| HW-14 | 相机 QR | 屏幕二维码在弱光 / 高亮 / 远距离下识别率；UR 多帧扫描 |

---

## 2. 软硬件矩阵

至少覆盖：

- Android：一台带 StrongBox 的旗舰设备、一台仅 TEE 的中端设备、一台无 NFC / BLE 异常设备；
- iOS：一台 Face ID 设备、一台 Touch ID / 无 Face ID 设备；
- YubiKey 5 NFC：至少两把，测试备份与 PIN 重试流程；
- 用于对照的 YubiKey 5C NFC（如可获得）。

记录每项：

- 设备型号、系统版本、厂商 ROM；
- App / SDK 版本；
- 测试步骤、预期结果、实际输出；
- 失败截图 / 日志（不含密钥材料）；
- 结论：通过 / 降级 / 不可用。

---

## 3. 验证步骤草案

### 3.1 YubiKey hmac-secret

1. 重置测试 YubiKey（或用测试 credential），设置 FIDO2 PIN。
2. 调用 `authenticatorMakeCredential`，启用 `hmac-secret` 扩展。
3. 记录 credential ID。
4. 调用两次 `authenticatorGetAssertion`，传入相同 32 字节 salt。
5. 断言两次 32 字节输出一致；确认 PIN + 触摸均被要求。
6. 错误 PIN 多次尝试，观察重试计数与锁定行为。
7. 重新插拔 / 重新贴卡后再次 GetAssertion，确认 credential 可用。

### 3.2 PIV 9D RSA 解密

1. 在 9D 生成 RSA-2048 密钥，设置 touch policy `always`，PIN policy 按设计。
2. 导出公钥；用 RSA-OAEP-SHA256 加密随机 32 字节 shard。
3. 通过 NFC 执行 PIV `GENERAL AUTHENTICATE` 解密。
4. 断言返回 shard 与原文一致；未触摸 / PIN 错误时失败。
5. 记录耗时、是否需要重新贴卡。

### 3.3 Android StrongBox / auth-per-use

1. 生成 KeyStore 密钥，检查 `isStrongBoxBacked` 与 attestation。
2. 配置 `setUserAuthenticationParameters(0, AUTH_DEVICE_CREDENTIAL)`。
3. 通过 `BiometricPrompt` + `CryptoObject` 触发；记录行为。
4. 锁屏密码变更、移除锁屏、指纹变更后重测。
5. 卸载重装，确认密钥被删除、信封无法解密。
6. 模拟设备时间修改，确认过期校验行为符合预期。

### 3.4 iOS Secure Enclave

1. 创建 Secure Enclave P-256 密钥，设置设备凭证 access control。
2. 执行 ECDH / 签名操作，确认系统认证提示。
3. 验证换机 / 备份后密钥不可迁移。
4. 记录 App 卸载重装后的 Keychain / SE 状态。

---

## 4. 报告模板

```
设备：
系统版本：
YubiKey 序列号 / 固件：
YubiKey 应用：FIDO2 / PIV
测试项：HW-xx
步骤：
实际结果：
是否通过：
备注：
```
