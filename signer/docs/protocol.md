# 签名请求 / 响应协议

- 版本：1
- 日期：2026-12-17
- 关联 schema：
  - [sign-request.schema.json](protocol/sign-request.schema.json)
  - [sign-response.schema.json](protocol/sign-response.schema.json)
  - [watch-only.schema.json](protocol/watch-only.schema.json)
- 关联文档：[签名端实现文档](signer-implementation.md)

---

## 1. 范围

本文档定义 Phone A（展示端）与 Phone B（签名端）之间的签名协议 v1：

- 配对与身份；
- watch-only 导出；
- `sign-request` 字段与签名；
- `sign-response`（签名成功 / 拒绝）；
- 错误码；
- 版本与扩展规则。

传输层（二维码 UR / BLE）只负责搬运这些对象；协议的正确性由应用层签名保证。

---

## 2. 身份与签名格式

- Phone A 身份密钥：P-256 ECDSA（设备安全存储）；可选 Ed25519。
- Phone B 身份密钥：P-256 ECDSA（Keystore / Secure Enclave）。
- 签名格式：
  - `p256:<base64url>`：64 字节原始 `r || s`，ECDSA P-256 + SHA-256，low-S。
  - `ed25519:<base64url>`：64 字节 Ed25519 签名（仅作为可选实现）。
- 配对指纹：双方身份公钥的 SHA-256 按 Base32 / 词表编码，至少 8 位；两端人工核对。

### 2.1 请求签名

```
request_without_sigA = request 对象删除 sigA 字段后的确定性 CBOR 编码
msgA = SHA-256("kp-wallet/request/v1" || request_without_sigA)
sigA = ECDSA_P256(phoneA_identity_key, msgA)
```

### 2.2 响应签名

```
response_without_sigB = response 对象删除 sigB 字段后的确定性 CBOR 编码
msgB = SHA-256("kp-wallet/response/v1" || response_without_sigB)
sigB = ECDSA_P256(phoneB_identity_key, msgB)
```

### 2.3 确定性 CBOR

- 使用 RFC 8949 core deterministic encoding；
- 不重复 key；
- 数值使用最短编码；
- 未知字段在 v1 中拒绝，不静默忽略；
- 最大请求尺寸 64 KiB，最大响应 128 KiB。

---

## 3. 配对与 watch-only 导出

### 3.1 配对流程

1. Phone A 生成身份密钥，并显示配对二维码（公钥、名称、指纹）。
2. Phone B 生成身份密钥，并显示配对二维码。
3. 两端互相扫描并人工核对指纹。
4. 双方保存对方身份公钥与配对记录。
5. Phone B 导出 watch-only 描述给 Phone A（可以复用配对二维码，也可以单独导出）。

### 3.2 watch-only 描述

schema：[watch-only.schema.json](protocol/watch-only.schema.json)

```json
{
  "v": 1,
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "name": "Main Wallet",
  "accounts": [
    {
      "index": 0,
      "path": "m/44'/60'/0'/0/0",
      "address": "0x1111111111111111111111111111111111111111"
    }
  ],
  "chains": [1, 8453, 42161],
  "xpub": "optional-extended-public-key",
  "createdAt": 1730000000,
  "sigB": "p256:base64url..."
}
```

规则：

- 只包含公开地址 / xpub / 链列表；
- 不含 seed、私钥、KEK、支付 PIN；
- `xpub` 会暴露该账户全部派生地址，必须单独提示隐私影响，可由用户选择是否导出；
- Phone A 只展示地址与余额，不能凭该描述签名；
- 钱包更换、增加账户、链列表变更后需要重新导出；
- 收到 watch-only 描述时 Phone A 验证 `sigB` 与已配对 Phone B 身份公钥。

---

## 4. sign-request

schema：[sign-request.schema.json](protocol/sign-request.schema.json)

### 4.1 示例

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

### 4.2 必填字段与校验

| 字段 | 规则 |
|---|---|
| `v` | 必须为 `1` |
| `requestId` | 128-bit 随机值；签名端去重，防重放 |
| `walletId` | 必须匹配签名端已保存的信封 |
| `account.index` | 账户索引，必须与 `account.path` 对应 |
| `account.path` | 例如 `m/44'/60'/0'/0/0`；签名端按此派生 |
| `account.address` | 派生结果必须与它一致；不一致拒绝 |
| `chainId` | 必须在签名端链白名单内 |
| `createdAt` / `expiresAt` | 有效期默认 ≤ 300 秒；本地时钟校验 |
| `kind` | `transaction` / `typedData` / `message`；保留 `batch` 到 v2 |
| `source` | `viewer` / `dapp` / `system`；`dapp` 必填 `origin` 与 `method` |
| `tx` | `kind=transaction` 时必填 |
| `typedData` | `kind=typedData` 时必填 |
| `message` | `kind=message` 时必填；`messageFormat` 为 `utf8` 或 `hex` |
| `viewerSummary` | 不可信，只用于比对；不一致时拒签 |
| `sigA` | Phone A 身份签名，按 2.1 计算 |

### 4.3 钱包 / 账户绑定规则

签名端必须执行：

1. 按 `walletId` 查找对应 seed 信封；不存在则拒绝。
2. 按 `account.index` / `account.path` 派生地址。
3. 派生地址必须等于 `account.address`；否则拒绝。
4. `kind=transaction` 时，交易签名的发送地址就是该派生地址；dApp 的 `from`（如果提供）必须与它一致。
5. `kind=typedData` 时，签名密钥也必须来自该账户地址。
6. 以上任一不匹配返回 `ACCOUNT_MISMATCH` / `WALLET_UNKNOWN`。

### 4.4 dApp 来源

- `source.type = dapp` 时，`origin` 与 `method` 必填；
- `origin` 是 Phone A 声明的域名 / URI；Phone B 离线无法验证，只展示并标注「由展示端提供，未离线验证」；
- `method` 例如 `eth_sendTransaction`、`eth_signTypedData_v4`、`personal_sign`；
- `source` 不包含 WalletConnect session secret、RPC 凭据等敏感内容；
- `eth_sign` 默认拒绝；`personal_sign` 与 `eth_signTypedData_v4` 走独立审核页。

### 4.5 请求示例：消息签名

```json
{
  "v": 1,
  "requestId": "9a0e...",
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "account": {
    "index": 0,
    "path": "m/44'/60'/0'/0/0",
    "address": "0x1111111111111111111111111111111111111111"
  },
  "chainId": 1,
  "createdAt": 1730000000,
  "expiresAt": 1730000300,
  "kind": "message",
  "source": {
    "type": "dapp",
    "name": "Example DEX",
    "origin": "https://example.exchange",
    "method": "personal_sign"
  },
  "message": "Sign in to Example DEX ...",
  "messageFormat": "utf8",
  "sigA": "p256:base64url..."
}
```

---

## 5. sign-response

schema：[sign-response.schema.json](protocol/sign-response.schema.json)

### 5.1 成功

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

对于 `typedData` / `message`，`result` 为：

```json
{
  "kind": "message",
  "signature": "0x...",
  "signerAddress": "0x1111111111111111111111111111111111111111"
}
```

### 5.2 拒绝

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

拒绝响应也必须带 `sigB`，让 Phone A 能确认是签名端返回的拒绝，而不是传输错误。

### 5.3 错误码

| reasonCode | 含义 |
|---|---|
| `USER_REJECTED` | 用户主动拒绝 |
| `REQUEST_EXPIRED` | 请求过期 |
| `REQUEST_REPLAY` | requestId 已处理 |
| `REQUEST_INVALID` | 版本 / 字段 / 签名格式错误 |
| `UNSUPPORTED_CHAIN` | 链不在白名单 |
| `UNSUPPORTED_TX_TYPE` | 交易类型未实现 |
| `UNSUPPORTED_METHOD` | dApp 方法未支持 |
| `WALLET_UNKNOWN` | walletId 不存在 |
| `ACCOUNT_MISMATCH` | 派生地址与 account.address / from 不一致 |
| `SUMMARY_MISMATCH` | viewerSummary 与实际交易不一致 |
| `PAYLOAD_INVALID` | tx / typedData / message 解码失败 |
| `AUTH_FAILED` | 系统认证 / YubiKey / 支付 PIN 失败 |
| `HARDWARE_UNAVAILABLE` | YubiKey 未连接、NFC 失败、StrongBox 不可用 |
| `AEAD_FAILED` | 信封解密失败 |
| `BLIND_SIGN_DISABLED` | 盲签未启用，或未知合约 / selector |
| `POLICY_REJECTED` | 本地策略（限额、白名单等）拒绝 |
| `INTERNAL_ERROR` | 其他内部错误 |

---

## 6. 校验顺序

1. 解析 CBOR；检查尺寸、尾随数据；校验 schema 与 `v == 1`。
2. 校验 `sigA` 与已配对 Phone A 身份公钥。
3. 校验 `requestId` 未使用、`createdAt` / `expiresAt` 有效。
4. 按 `walletId` 找到信封；按 `account` 派生并核对地址。
5. 校验 `chainId` 白名单。
6. 校验 `kind` 与载荷匹配；校验 `source` 类型。
7. 解码 `tx` / `typedData` / `message`；未知类型、未知 selector 拒绝。
8. 校验 `viewerSummary` 与解码结果一致；不一致返回 `SUMMARY_MISMATCH`。
9. 展示、风险提示、用户确认。
10. 认证、解锁、签名、清零、返回响应。

任何一步失败：若请求已通过身份校验，返回带 `reasonCode` 的签名拒绝响应；若身份无法验证，直接丢弃。

---

## 7. 版本与扩展

- `v` 递增；未知版本拒绝。
- v1 的 `kind` 仅支持 `transaction` / `typedData` / `message`；`batch` 保留到 v2。
- 非 EVM 链的载荷扩展在链适配器文档中定义，但仍沿用 `walletId` / `account` / `source` / `sigA` / `sigB` 外壳。
- 新增字段必须在新版本中定义；旧版本遇到未知关键字段拒绝。
- `viewerSummary`、`source.origin`、模拟结果都是不可信提示，不能参与安全判断。
