# 同机双 App 通信与校验（Local Transport）

- 版本：0.1
- 日期：2026-12-17
- 范围：Phone A（主 App）与 Phone B（签名端）安装在同一台设备时的传输实现
- 关联文档：[主 App 实现文档](../main/docs/main-app.md)、[签名端实现文档](../signer/docs/signer-implementation.md)、[协议](../signer/docs/protocol.md)

---

## 1. 结论

同机模式可行，但它是 **convenience mode**，不是 air-gap。

- 请求 / 响应仍使用现有 `sign-request` / `sign-response` 协议，字段、签名、校验全部不变；
- 只把 QR / BLE 替换成系统内 IPC；
- seed 信封、TEE / Secure Enclave 密钥、Keystore alias 永远保留在签名端自己的 App 容器；
- 共享通道只传递临时请求 / 响应文件或 IPC 字节；
- 系统级应用身份校验（Android 签名权限 / iOS 同 Team App Group）是补充，协议级 `sigA` / `sigB` 仍是最终依据。

```
Transport interface:
  send(request_bytes) -> response_bytes
```

同一套请求 / 响应协议可挂多种 Transport：`LocalTransport`、`QrTransport`、`BleTransport`。

---

## 2. 信任边界

| 项目 | 主 App | 签名端 |
|---|---|---|
| seed / 私钥 / KEK | 不保存 | 只保存在自己的容器中 |
| 身份密钥 | 自己的 P-256（TEE / SE） | 自己的 P-256（TEE / SE） |
| 请求签名 | `sigA` | 验证 `sigA` |
| 响应签名 | 验证 `sigB` | 生成 `sigB` |
| 通道 | Intent / App Group / callback | 只接收同源请求 |
| 签名确认 UI | 不提供 | 必须自己显示并等待用户确认 |

**同机不会降低签名端的校验要求：**
- 仍要按 [protocol.md](../signer/docs/protocol.md) 验证 `sigA`、`requestId`、`walletId`、`account`、`chainId`、payload；
- 仍要显示完整交易、风险、收款方；
- 仍要执行 TEE / YubiKey / 支付 PIN 认证；
- 仍不能静默签名、自动签名或跳过用户确认。

---

## 3. Android 实现

### 3.1 应用间调用：显式 Activity + 签名级权限

签名端声明：

```xml
<permission
    android:name="com.example.wallet.SIGN_REQUEST"
    android:protectionLevel="signature" />

<activity
    android:name=".SignerActivity"
    android:exported="true"
    android:permission="com.example.wallet.SIGN_REQUEST" />
```

要求：

- 主 App 与签名端使用同一个签名证书；
- 主 App 通过显式 `ComponentName` / `setPackage()` 启动，不接受隐式 Intent 解析；
- 签名端检查 `getCallingPackage()` / 调用方签名摘要；
- 不使用 `sharedUserId`（已废弃且破坏隔离）；
- 不使用 External Storage、公共目录、剪贴板传递请求。

### 3.2 请求传递

- 小请求：Intent extras 传 `sign-request` 的 CBOR / JSON 字节；上限 64 KiB。
- 大请求：主 App 写入临时文件，通过 `FileProvider` 生成 content URI，使用 `ClipData` + `FLAG_GRANT_READ_URI_PERMISSION` 临时授权给签名端；
- 签名端只读自己收到的 URI，校验大小、文件名与 `sigA`，读取后删除临时文件；
- 请求必须包含 `requestId`、`sigA` 与完整协议字段。

### 3.3 响应返回

- 小响应：`setResult(RESULT_OK, intent)` 放 `sign-response`；
- 大响应：签名端写入临时文件，返回 content URI；主 App 读取后验证 `sigB`；
- 用户取消：`RESULT_CANCELED`，主 App 标记 `REJECTED`（原因码可为 `USER_REJECTED`）；
- 主 App 必须验证 `sigB`、`signerAddress`、`signedTx` 等字段后才广播。

### 3.4 可选：Bound Service

可用 AIDL / Bound Service 作为低层通道，但必须：

- 使用签名级权限；
- 在 `onBind` / 每个 transaction 中用 `Binder.getCallingUid()` 校验调用方包签名；
- 签名 UI 仍由签名端 Activity 前台呈现；
- 注意后台启动 Activity 限制与进程死亡后的重试。

v1 推荐使用 Activity + `setResult`，因为用户确认流程天然需要前台 UI。

### 3.5 同机 Android 的额外限制

- 签名端不申请 `INTERNET` 权限；
- 主 App 的 RPC 网络与签名端无关；
- 设备 root / 定制 ROM / 悬浮窗仍可能攻击 UI，签名端需遵守安全加固章节。

---

## 4. iOS 实现

### 4.1 App Group 共享容器

两个 App 必须属于同一 Team、配置同一 App Group：

```
group.com.example.wallet
  wallet-signer/requests/<requestId>.cbor
  wallet-signer/responses/<requestId>.cbor
```

规则：

- 只共享请求 / 响应临时文件，不共享 seed 信封、KEK、Keychain 项；
- 文件名仅允许 `<requestId>.cbor`，校验并拒绝路径穿越；
- 使用 `NSFileCoordinator` + 原子写；
- 设置文件保护（如 `completeFileProtection`）；
- 请求 / 响应处理完成后删除对应文件。

### 4.2 请求 / 响应流转

1. 主 App 写入 `requests/<requestId>.cbor`；
2. 主 App 通过 Universal Link 打开签名端，URL 只带 `requestId`：
   `https://wallet.example/sign?requestId=...`
3. 签名端读取对应文件，验证 `sigA`，展示交易并认证；
4. 签名端写入 `responses/<requestId>.cbor`；
5. 签名端通过回调 Universal Link 打开主 App；
6. 主 App 读取响应，验证 `sigB`，删除文件。

**注意：**
- 不要把完整请求塞进 URL；URL 只做跳转与定位；
- 自定义 URL scheme 可能被劫持，优先 Universal Link；
- URL 参数、文件内容都不可信；以 `sigA` / `sigB` 为准；
- 主 App 与签名端使用不同的 Keychain access group；签名端密钥不共享；
- iOS 没有 per-app 断网权限；同机模式不是严格离线。

### 4.3 同机配对

1. 主 App 通过 App Group 写 `pair-request`（含身份公钥、名称）；
2. 打开签名端配对页；签名端展示“允许主 App 配对”；
3. 用户确认；
4. 签名端写 `pair-response`（自身身份公钥 + watch-only 描述 + `sigB`）；
5. 主 App 验证 `sigB` 后保存。

Android 对应使用签名端配对 Activity；流程相同。

---

## 5. 校验流程（同机也必须执行）

1. 主 App 用身份密钥生成 `sigA`；
2. 签名端验证 `sigA` 与已配对 Phone A 公钥；
3. 校验 `requestId` 未使用、未过期；
4. 按 `walletId` / `account` 派生地址并核对；
5. 校验 `chainId` 白名单、`kind`、`source`；
6. 独立解码并展示交易；
7. 用户确认 + TEE / YubiKey / 支付 PIN 认证；
8. 签名端生成 `sigB`；
9. 主 App 验证 `sigB`、`signerAddress`、`signedTx` 与原始草稿一致；
10. 通过后才广播。

**通道级校验：**

| 平台 | 系统级检查 | 仍需检查 |
|---|---|---|
| Android | 签名级权限、显式组件、调用方包签名 | `sigA` / `sigB`、字段、重放 |
| iOS | App Group 同 Team、Universal Link 来源 | `sigA` / `sigB`、字段、重放 |

---

## 6. 安全限制

同机双 App 是应用层隔离，不是物理隔离：

- 设备被 root / 越狱或系统被攻破时，两个 App 的 sandbox 都可能失效；
- TEE / Secure Enclave 保护密钥不被导出，但不保护屏幕 UI、PIN 输入、点击目标；
- 悬浮窗、无障碍服务、tapjacking 可诱导签名；需启用 `FLAG_SECURE`、`setHideOverlayWindows`、`filterTouchesWhenObscured`、系统认证 UI；
- 主 App 被攻破时只能提交请求，签名端必须独立解码与确认；
- 签名端泄露时，主 App 的网络安全状态不会提供额外保护；
- 高价值资产仍优先双机 air-gap；同机模式适合日常使用 / 备用。

**禁止：**

- 共享 seed / KEK / Keychain 项；
- 让签名端自动接受主 App 请求；
- 在 URL / Intent / App Group 文件中直接信任“来源”；
- 使用公共外部存储或剪贴板传递交易；
- 同机模式下跳过 `sigA` / `sigB` 验证。

---

## 7. 测试清单

| 测试 | 预期 |
|---|---|
| 非同签名 App 启动签名 Activity | 被签名权限拒绝 |
| Intent 隐式解析 / 篡改 | 不进入签名流程 |
| 请求大小 > 64 KiB | 拒绝或走 FileProvider 并校验大小 |
| App Group 文件被篡改 | `sigA` 验证失败 |
| 响应被伪造 | `sigB` 验证失败 |
| `walletId` / `account` 不匹配 | 签名端拒绝，返回 `WALLET_UNKNOWN` / `ACCOUNT_MISMATCH` |
| 请求重放 | `requestId` 去重拒绝 |
| 用户取消 / 超时 | 主 App 不广播；状态为 canceled / expired |
| 签名端拒签 | 主 App 显示 reasonCode，不广播 |
| 主 App 响应校验 | 字段 / 地址 / 签名恢复全通过才广播 |
| 同机切换 / 后台 | 状态恢复正确，临时文件清理 |
| iOS 回调 URL 劫持 | 只信 `sigB`，不信 URL 内容 |
| 签名端无网络权限（Android） | 无法访问网络，请求通过 IPC 完成 |
