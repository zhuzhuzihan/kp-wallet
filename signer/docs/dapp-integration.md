# dApp 接入规划

- 版本：0.1
- 日期：2026-12-17
- 关联文档：[签名端实现文档](signer-implementation.md)、[签名端 UI 设计](signer-ui.md)

---

## 1. 结论

**dApp 接入加到展示端 Phone A，不放到签名端 Phone B。**

- **Phone A**：负责 dApp 连接、WalletConnect / 深度链接 / 内置浏览器、会话管理、RPC / 模拟、请求组装、签名结果回传。
- **Phone B**：保持离线，只接收 Phone A 转发的标准化签名请求；负责解析、展示、认证与签名。
- **Phone B 不安装 WalletConnect，不访问 dApp，不保存 dApp 会话，不连接 RPC。**

```
dApp / WalletConnect
        │
        ▼
┌─────────────────────┐       二维码 / BLE 签名请求      ┌─────────────────────┐
│ Phone A（展示端）   │ ─────────────────────────────▶ │ Phone B（签名端）   │
│ dApp Bridge         │ ◀───────────────────────────── │ dApp Review         │
│ 会话 / RPC / 模拟   │        签名结果                  │ 离线解析 / 签名      │
└─────────────────────┘                                └─────────────────────┘
```

这样即使 Phone A 上的 dApp 或浏览器被攻破，攻击者最多只能提交签名请求，不能直接取得或使用私钥；最终仍由 Phone B 展示真实交易并由用户确认。

---

## 2. Phone A：dApp Bridge

新增模块 `dapp-bridge`：

| 能力 | 说明 |
|---|---|
| WalletConnect v2 / Reown | 连接移动端 / 桌面端 dApp，管理 session、topic、pairing |
| 深度链接 / Universal Link | 从外部浏览器跳转回展示端，处理签名请求 |
| 内置 dApp 浏览器（可选） | WebView 仅运行在 Phone A，不接触私钥；默认不启用也不保存敏感登录态 |
| 会话管理 | 每个 dApp 显示名称、域名、链、连接时间、权限 |
| 链切换 | 处理 `wallet_switchEthereumChain` / `wallet_addEthereumChain`；展示端本地确认 |
| 请求组装 | 将 dApp 请求转换为统一 `sign-request`，附 method、origin、chainId、payload |
| 模拟与提示 | 可选调用 RPC 做交易模拟；结果标记为「未由签名端验证」 |
| 结果回传 | 从 Phone B 取回签名 / 签名交易，返回 dApp |

Phone A 的 UI 建议：

- 底部新增 `dApp` 或放在`设置 → dApp 连接`；
- 首页显示已连接 dApp、当前链、待处理请求；
- 收到请求后先展示 dApp 域名、请求类型、目标链、模拟结果；
- 点击「发送到签名端」后显示二维码 / BLE 状态；
- 签名期间 Phone A 不展示「已成功」，只显示「请到 Phone B 审核」。

**不得发送给 Phone B 的内容：** WalletConnect session key、topic secret、dApp access token、RPC 凭据。

---

## 3. Phone B：dApp Review

Phone B 不新增网络模块，只在现有请求协议中增加 `source` 字段，并增加独立的消息签名流程。

### 3.1 请求协议扩展

```json
{
  "v": 1,
  "requestId": "7f3a9c2e-...",
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "account": {
    "index": 0,
    "path": "m/44'/60'/0'/0/0",
    "address": "0x1111111111111111111111111111111111111111"
  },
  "chainId": 8453,
  "source": {
    "type": "dapp",
    "name": "Example DEX",
    "origin": "https://example.exchange",
    "method": "eth_sendTransaction"
  },
  "kind": "transaction",
  "tx": {
    "type": 2,
    "nonce": 12,
    "to": "0x...",
    "value": "1000000000000000",
    "gas": "21000",
    "maxFeePerGas": "30000000000",
    "maxPriorityFeePerGas": "1000000000",
    "data": "0x"
  },
  "viewerSummary": {
    "action": "swap",
    "detail": "由 Phone A 模拟，未由签名端验证"
  },
  "sigA": "p256:base64url..."
}
```

- `source.origin` 是 **Phone A 声明**的 dApp 来源，Phone B 离线无法验证；UI 必须标注「由展示端提供，未离线验证」。
- 请求必须按 [protocol.md](protocol.md) 带 `walletId` 与 `account`；dApp 的 `from` 必须等于 `account.address`。
- v1 的 `kind`：`transaction` / `typedData` / `message`；`batch` 保留到 v2。
- 不发送 WalletConnect session secret、RPC URL 凭据等敏感会话数据。
- `sigA` 仍然覆盖完整请求，防止在传输中篡改；但不能证明 dApp 域名真实。

### 3.2 方法处理

| dApp 方法 | Phone B 处理 |
|---|---|
| `eth_sendTransaction` | 按普通交易解析；展示 dApp 来源、chainId、收款方、金额、data、授权风险 |
| `eth_signTypedData_v4` | 独立 EIP-712 审核页；展示 domain、types、message；对 Permit / Permit2 强制高风险提示 |
| `personal_sign` | 独立消息签名页；显示完整消息和来源域名；消息为二进制/十六进制时警告；默认不允许盲签 |
| `eth_sign` | 默认拒绝，不提供入口；它签的是任意哈希，风险不可展示 |
| `eth_signTransaction` | 默认关闭；若启用，按交易审核处理，不提供盲签 |
| `wallet_sendCalls`（EIP-5792） | 初期拒绝；后续支持批量审核，必须逐调用展示 |
| `wallet_switchEthereumChain` / `wallet_addEthereumChain` | 不产生签名，由 Phone A 处理；Phone B 只更新/检查链白名单 |
| `eth_requestAccounts` / `eth_accounts` | Phone A 返回 watch-only 地址；不经过签名端，不需要签名 |
| `wallet_requestPermissions` | Phone A 处理；Phone B 不参与 |
| `personal_sign` 用于 SIWE | 允许，但必须显示 domain、URI、statement、nonce、expiry；domain 与来源不一致时警告 |

### 3.3 消息签名与交易签名分离

`personal_sign` 和 `eth_signTypedData_v4` 不是交易，但同样可能授权资产（如 Permit、Permit2、离线白名单）。因此：

- 使用独立页面，不能混在交易收据页里；
- 显示签名对象、domain、spender、额度、过期时间；
- 对 `Permit` / `Permit2` / 无限授权使用红色风险；
- 记录审计日志；日志中区分 `tx` / `typedData` / `message`。

### 3.4 Phone B UI 流程

1. 扫描 / 接收 Phone A 请求；
2. 显示 `dApp 来源（未验证）`、请求类型、链、method；
3. 展示交易或消息内容；
4. 风险提示：合约未知、授权无限、消息签名、摘要不一致；
5. 用户确认后走 TEE / YubiKey / 支付 PIN 认证；
6. 返回签名结果或拒绝结果。

---

## 4. 安全边界

| 风险 | 处理 |
|---|---|
| Phone A 被攻破 | 只能提交签名请求；Phone B 独立解码，用户看到真实交易 |
| dApp 域名伪造 | Phone A 负责展示实际域名；Phone B 显示声明来源并标注未验证；高风险请求按原规则阻断 |
| WalletConnect 会话泄露 | 会话只在 Phone A；Phone B 不存 session 凭据 |
| 恶意 `personal_sign` | 独立消息页、完整展示、禁止盲签；难以展示的哈希直接拒绝 |
| 恶意 `eth_signTypedData_v4` | 显示 domain/type/message；Permit 类强制红色风险 |
| 批量请求夹带 | EIP-5792 初期拒绝；后续逐项展示，不提供一键全部签名 |
| dApp 模拟结果造假 | 标记为 Phone A 未验证结果；不作为签名端安全依据 |
| Phone A 返回假签名 | Phone A 无法伪造，签名结果可用签名地址校验；最终链上广播由 Phone A 负责 |
| chainId 混淆 | Phone B 独立校验请求 chainId 与链白名单；不匹配拒绝 |

---

## 5. 可选进阶：session key / 智能账户

如果使用 P-256 智能账户：

- dApp 会话仍在 Phone A；
- Phone A 可以持有 `session key`，链上策略限制每日额度、允许的合约、到期时间；
- 小额或高频 dApp 交互由 session key 完成，大额交易仍走 Phone B + YubiKey；
- `personal_sign` / EIP-1271 合约签名需要账户合约实现 `isValidSignature`，与 EOA 路径分开处理。

---

## 6. 分阶段实施

| 阶段 | 内容 |
|---|---|
| 1 | Phone A：WalletConnect v2 / 深度链接 + dApp 会话列表；Phone B：`eth_sendTransaction` 审核 |
| 2 | Phone B：EIP-712（`eth_signTypedData_v4`）与 `personal_sign` 独立页面；Permit 风险提示 |
| 3 | Phone A：交易模拟（标记未验证）；Phone B：模拟结果仅作参考展示 |
| 4 | 可选：EIP-5792 批量请求、智能账户 session key、EIP-1271 |

**不做的方向：** 在 Phone B 安装 dApp 浏览器、在 Phone B 连接 WalletConnect、在 Phone B 保存 dApp 会话、允许 Phone A 直接调用签名接口而不经请求协议。
