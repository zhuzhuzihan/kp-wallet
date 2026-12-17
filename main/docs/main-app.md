# 主 App（Phone A / 展示端）实现文档

- 版本：0.1
- 日期：2026-12-17
- 状态：设计基线
- 对应设备：Phone A（在线主 App）
- 关联项目：[wallet/signer](../../signer/README.md)
- 共享协议：[protocol.md](../../signer/docs/protocol.md)

---

## 1. 文档目的与范围

主 App 是加密钱包的在线侧：

- 展示地址、余额、代币和交易历史；
- 构造交易、估算手续费、调用 RPC、广播交易；
- 连接 dApp（WalletConnect / 深度链接 / 可选浏览器）；
- 向签名端 Phone B 发送标准化 `sign-request`，接收并验证签名响应；
- 不保存 seed、不保存私钥、不执行任何链上签名。

不在本文档范围内：

- seed 信封、YubiKey、TEE/Secure Enclave 密钥因子；
- `secp256k1` / `P-256` 签名；
- 助记词备份与恢复；
- 签名端的审批 UI。

这些属于 [wallet/signer](../../signer/README.md)。

### 1.1 关键原则

1. **主 App 无权花币**：没有 seed、没有私钥、没有签名能力。
2. **主 App 是最不可信的输入端**：签名端必须独立解析交易，而不是相信主 App 的摘要。
3. **主 App 不提供助记词导入入口**：恢复钱包只能去签名端，避免把助记词输入在线端。
4. **所有签名必须逐笔经 Phone B 确认**：不提供自动签名、批量免确认或“记住本次授权”。
5. **主 App 可以展示余额、模拟和风险，但不能作为安全依据**。

---

## 2. 角色与信任边界

| 组件 | 信任等级 | 职责 |
|---|---|---|
| Phone A 主 App | 不可信在线端 | 展示、组装交易、连接 dApp、广播、保存 watch-only 信息 |
| Phone B 签名端 | 签名信任域 | 独立解析、展示、认证、签名 |
| RPC / 索引服务 | 不可信外部服务 | 提供 balance / nonce / gas / receipt / token 数据 |
| WalletConnect / dApp | 不可信外部会话 | 发起交易或消息签名请求 |
| 二维码 / BLE | 不可信传输 | 搬运已签名请求与响应 |

**主 App 被攻破的后果：**

- 泄漏地址、余额、交易历史、xpub、dApp 会话；
- 可以向签名端提交恶意签名请求；
- 不能直接盗取资产；最终仍由签名端展示真实交易并需要用户确认。

**因此签名端的验证必须独立于主 App：** 交易字段、地址、金额、授权、链 ID 都由签名端重新解码。

---

## 3. 系统架构

```
┌──────────────── Phone A（主 App）─────────────────┐
│ UI                                                │
│  ├─ 资产 / 发送 / 接收                            │
│  ├─ 活动 / dApp / 设置                            │
│  │                                                │
│  ├─ WalletStore（watch-only 账户）                │
│  ├─ PairingService（配对签名端）                   │
│  ├─ ChainRegistry / RpcPool                       │
│  ├─ BalanceService / TokenRegistry                │
│  ├─ TxBuilder / SignRequestService                │
│  ├─ ResponseVerifier / Broadcaster                │
│  ├─ DappBridge（WalletConnect / 深度链接）          │
│  ├─ AddressBook / ActivityService                 │
│  └─ SecurityService（身份密钥、App 锁）             │
└───────────────────────┬───────────────────────────┘
                        │ QR（UR / bc-ur） / BLE
                        ▼
┌──────────────── Phone B（签名端）─────────────────┐
│ 独立解析 → 展示 → 认证 → 签名 → sigB 响应         │
└───────────────────────────────────────────────────┘
```

---

## 4. 模块设计

| 模块 | 职责 | 关键输出 / 错误 |
|---|---|---|
| `PairingService` | 与 Phone B 配对、核对指纹、接收 watch-only 描述、验证 `sigB` | 配对记录 / 指纹不一致 / 签名无效 |
| `WalletStore` | 保存钱包、账户、地址、xpub、链列表、本地标签 | watch-only 数据 / 版本不兼容 |
| `ChainRegistry` | 链 ID、原生币、decimals、交易类型、RPC 列表 | 未知链 / 未启用链 |
| `RpcPool` | 多 RPC 节点、健康检查、fallback、`eth_chainId` 校验 | RPC 超时 / 链 ID 不一致 |
| `BalanceService` | 原生币与 ERC-20 余额、缓存、过期标记 | 余额过期 / RPC 错误 |
| `TokenRegistry` | token 元数据、来源标记、垃圾 token 过滤 | 未知 token / 自定义 token 未验证 |
| `TxBuilder` | 构造 EIP-1559 / legacy 交易、nonce、gas、ERC-20 calldata | 不支持交易类型 / 金额无效 |
| `SignRequestService` | 生成 `sign-request`、`sigA`、二维码 / BLE 发送、等待响应 | 请求超时 / 签名端拒绝 |
| `ResponseVerifier` | 验证 `sigB`、`signerAddress`、解析并核对 `signedTx` | 响应被篡改 / 字段不一致 |
| `Broadcaster` | `eth_sendRawTransaction`、重试、确认、reorg 处理 | 广播失败 / nonce 冲突 |
| `DappBridge` | WalletConnect v2、深度链接、可选浏览器、会话管理 | 会话过期 / 方法不支持 |
| `AddressBook` | 本地联系人、地址标签、EIP-55 校验 | 地址格式错误 |
| `ActivityService` | 本地交易记录与状态 | 状态不同步 |
| `SecurityService` | Phone A 身份密钥、App 锁、隐私保护 | 身份密钥不可用 |
| `NotificationService` | 可选本地通知；不显示敏感金额 / 地址 | 权限未授予 |

---

## 5. 数据模型

### 5.1 PairedSigner

```json
{
  "signerId": "signer-1",
  "name": "My Signer",
  "identityPublicKey": "p256:base64url...",
  "fingerprint": "8-char-fingerprint",
  "pairedAt": 1730000000,
  "lastUsedAt": 1730000100
}
```

### 5.2 WatchOnlyDescriptor

来自签名端，schema：`../../signer/docs/protocol/watch-only.schema.json`。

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
  "xpub": "optional",
  "sigB": "p256:base64url..."
}
```

### 5.3 TransactionDraft

```json
{
  "draftId": "draft-001",
  "walletId": "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
  "account": {
    "index": 0,
    "path": "m/44'/60'/0'/0/0",
    "address": "0x1111111111111111111111111111111111111111"
  },
  "chainId": 8453,
  "kind": "transaction",
  "asset": {
    "type": "native",
    "symbol": "ETH",
    "decimals": 18
  },
  "to": "0x2222222222222222222222222222222222222222",
  "value": "1000000000000000",
  "data": "0x",
  "nonce": 12,
  "gasLimit": "21000",
  "maxFeePerGas": "30000000000",
  "maxPriorityFeePerGas": "1000000000",
  "createdAt": 1730000000
}
```

### 5.4 SignRequest / Response

- 请求字段遵循 `signer/docs/protocol.md` 的 `sign-request`。
- 成功 / 拒绝响应遵循 `sign-response.schema.json`。
- 主 App 必须校验 `sigB`、`signerAddress`、`result.kind` 以及与原始草稿的一致性。

### 5.5 Activity

- `chainId`、`txHash`、`nonce`、`status`、`blockNumber`、`confirmations`、`createdAt`、`signedAt`、`broadcastAt`、`errorCode`。
- 记录 `requestId` 与 `source`（viewer / dapp），便于审计与排查。

---

## 6. 配对与 watch-only 同步

1. Phone A 生成身份密钥（P-256，存放在 TEE / Secure Enclave）。
2. Phone A 显示配对二维码（身份公钥、名称、指纹）。
3. Phone B 扫描后显示自身二维码；Phone A 扫描并人工核对指纹。
4. Phone B 导出 watch-only 描述（`walletId`、accounts、chains、xpub、`sigB`）。
5. Phone A 验证 `sigB` 后保存。
6. 钱包增加账户、切换链、重配签名端后重新导出。

**规则：**

- `xpub` 默认不导出；开启前提示会暴露全部派生地址。
- watch-only 描述不包含 seed、私钥、KEK、支付 PIN。
- watch-only 描述仅用于余额和交易组装，不能作为签名权限。
- 若 Phone A 卸载重装：身份密钥丢失，重新配对即可；资产不受影响。
- 若 Phone B 丢失：主 App 仍可查看余额，但无法发送；引导用户用签名端恢复/备用设备。
- 同机双 App 模式的配对与通信见 [local-transport.md](../../docs/local-transport.md)；它使用同一套 `sign-request` / `sign-response` 协议。

---

## 7. 核心流程

### 7.1 接收

- 选择账户 / 链；
- 显示完整地址、EIP-55 校验和、二维码；
- 可选复制地址（复制后提示核对校验和）；
- 提醒用户核对链和地址；不显示「已到账」营销文案。

### 7.2 发送交易

1. 选择钱包 / 账户 / 链 / 资产。
2. 输入收款地址或扫描二维码；验证 EIP-55；地址簿比对；ENS 解析需标明来源。
3. 输入金额；检查余额（标注缓存时间）。
4. 估算 nonce、gas、maxFeePerGas、maxPriorityFeePerGas；链不支持 EIP-1559 时走 legacy。
5. 组装 `TransactionDraft`；构造 calldata（ERC-20 transfer / approve 等）。
6. 生成 `requestId`、`request`，包含 `walletId`、`account`、`chainId`、`kind`、`source`、`tx`；用 Phone A 身份密钥签名 `sigA`。
7. 展示二维码给 Phone B；BLE（如启用）发送；显示等待状态与倒计时。
8. 扫描 Phone B 返回的响应二维码 / BLE 响应。
9. `ResponseVerifier` 验证 `sigB`、`status`、`signerAddress`。
10. 解析 `signedTx`，核对 chainId、nonce、to、value、data、gas / fee 与 `TransactionDraft` 一致；恢复签名地址必须等于 `account.address`。
11. 验证通过后广播；记录 txHash；进入活动状态。
12. 如果签名端拒绝或响应校验失败，不广播，显示原因码。

**签名端等待页：**

- 大二维码 + 剩余有效期；
- 「请用签名端扫描」；
- 取消按钮：取消后本 requestId 标记为 canceled，后续签名响应不再广播；
- 有效期过期后需要重新生成新 requestId 的请求，不复用旧 ID。

### 7.3 dApp 请求

- WalletConnect v2 / 深度链接 / 可选内置浏览器（默认不启用）；
- dApp 请求先在 Phone A 展示：来源域名、方法、链、模拟结果；
- `eth_sendTransaction` → `kind=transaction`；
- `eth_signTypedData_v4` → `kind=typedData`；
- `personal_sign` → `kind=message`；
- `eth_sign` 默认拒绝；
- `wallet_switchEthereumChain` / `wallet_addEthereumChain` 在 Phone A 处理，不进入签名端；
- `eth_requestAccounts` 返回 watch-only 地址，需用户确认；
- WalletConnect session secret、RPC 凭据不发送给 Phone B。

完整协议见 [dapp-integration.md](../../signer/docs/dapp-integration.md)。

### 7.4 消息签名回传

- 签名端返回 `result.kind=typedData/message` 的 `signature`；
- Phone A 验证 `sigB`；
- 对 EOA 可用地址验证签名；智能账户需要 EIP-1271 调用 RPC（后续）；
- 将结果返回 dApp，不广播。

### 7.5 广播与确认

- 使用 `eth_sendRawTransaction` 发送已签名交易；
- 多 RPC 广播需以同一 raw tx 进行，txHash 相同；
- 记录 `txHash`，轮询 `eth_getTransactionReceipt`；
- 状态：`pending` / `confirmed` / `failed` / `dropped` / `replaced`；
- 处理 `nonce too low`、`already known`、`underpriced`、`insufficient funds`；
- 后续可加 RBF / cancel 流程；v1 只显示问题与重建交易入口。

---

## 8. 状态机

```
DRAFT
  │ build request
  ▼
REQUEST_READY ──QR/BLE──▶ WAITING_SIGNER
                              ├─ SIGNED → VERIFYING → VERIFIED → BROADCASTING → PENDING → CONFIRMED
                              ├─ REJECTED
                              ├─ EXPIRED
                              └─ CANCELED

VERIFYING → VERIFY_FAILED（不广播）
BROADCASTING → BROADCAST_FAILED（可重试同一 raw tx）
PENDING → FAILED / DROPPED / REPLACED
```

强制规则：

- 未通过 `VERIFYING` 不得广播；
- 任何失败都不能用「已成功」UI 掩盖；
- 取消后的 requestId 不再接受响应；
- 过期请求必须使用新 requestId 重签；
- 签名端拒绝后不自动重试，除非用户重新发起。

---

## 9. 链与代币支持

主 App 的链范围与签名端保持一致：

- MVP：Ethereum、Base、Arbitrum One、Optimism、Polygon、Sepolia；
- 扩展：BNB Chain、Avalanche C、Gnosis、Linea、Scroll、zkSync Era 等；
- 非 EVM 链需链适配器，主 App 同时需要交易构造器与解码器。

**ERC-20 支持：**

- 任意标准 ERC-20 通过合约地址收发；
- TokenRegistry 记录符号、decimals、来源（内置/自定义/在线）；
- 未知 token 显示合约地址和原始数值，不做安全承诺；
- 自定义 token 需用户手动输入合约地址并确认；
- 垃圾 / 空投 token 默认折叠，标记来源；
- NFT（ERC-721 / ERC-1155）单独模块，不混在 ERC-20。

**链 Registry 字段：**

- `chainId`、`name`、`nativeSymbol`、`nativeDecimals`；
- `txTypes`、`eip1559`、`eip2930`、`eip7702`；
- RPC endpoints、explorer（展示用，不参与签名）；
- token list 版本、更新来源。

**RPC 规则：**

- 每条链至少配置 2 个 RPC endpoint；
- 请求前校验 `eth_chainId` 与配置一致；
- 超时 5 秒，失败自动切换；
- 余额 / nonce / gas 缓存带时间戳，过期显示「数据可能过期」；
- 不把单一 RPC 返回的 token symbol / decimals 当安全事实。

---

## 10. 安全设计

### 10.1 身份密钥

- Phone A 生成 P-256 身份密钥，存放在 Keystore / StrongBox / Secure Enclave；
- 仅用于给 `sign-request` 签 `sigA`，不用于链上转账；
- 身份密钥丢失只影响配对，重新配对即可，不影响资产；
- 可选 App 锁：设备凭证 / 生物识别，保护隐私与防止误操作；支付授权由签名端负责。

### 10.2 响应校验

收到签名端响应后必须：

1. 验证 `sigB`（Phone B 身份公钥）；
2. 检查 `status`；
3. 检查 `result.kind` 与请求 `kind` 一致；
4. 检查 `signerAddress` 等于 `account.address`；
5. 解析 `signedTx`，核对 `chainId`、`nonce`、`to`、`value`、`data`、`gas`、`maxFeePerGas`、`maxPriorityFeePerGas`；
6. 校验签名恢复地址等于 `account.address`；
7. 计算 txHash 与响应中的 `txHash` 一致；
8. 任何不一致 → 不广播，标记 `VERIFY_FAILED`。

### 10.3 不可信数据

- RPC 返回的余额、nonce、gas、token 数据、交易模拟都可能不准确或被篡改；
- `viewerSummary`、模拟结果、dApp 返回内容都只做展示；
- 签名端看到的字段来自自己的解码；
- 主 App 不能因为「模拟成功」就自动广播。

### 10.4 dApp 风险

- 展示 dApp origin；punycode / 相似域名提示；
- WalletConnect session 保存在 Phone A；不传 session secret；
- 不自动签名；每次交易或消息都要经签名端确认；
- `eth_sign` 默认拒绝；`personal_sign` / EIP-712 走独立请求；
- 可选内置浏览器不预置登录态、不注入钱包脚本，默认关闭。

### 10.5 隐私

- watch-only xpub 会暴露全部派生地址；导出前提示；
- RPC 节点能看到地址与查询行为；允许用户自配节点，多节点时注意一致性；
- 本地历史、dApp 会话、地址簿应放在 app-private 存储；可选设备绑定加密；
- 通知栏不显示金额、地址、requestId 等敏感内容；
- 不接入广告、分析 SDK、远程配置；错误上报需做字段白名单。

### 10.6 禁止事项

- 不提供助记词 / 私钥导入页面；
- 不提供本地签名、离线签名、自动签名；
- 不将助记词、PIN、KEK 写入日志 / 剪贴板 / 通知；
- 不复用已取消 / 过期的 requestId；
- 不在响应未校验前广播交易。

---

## 11. 备份与恢复

主 App 没有 seed，因此：

- 主 App 丢失：资产安全；在新手机重新安装、配对签名端、重新导入 watch-only 即可；
- Phone A 本地数据丢失：重新配对、重新导出 watch-only；历史记录可能丢失，不影响资金；
- 签名端丢失：主 App 无法签名，显示「请恢复签名端」；不要在主 App 里输入助记词；
- 地址簿、RPC 设置、dApp 会话可做设置导出，但不包含任何私钥材料；
- 不把 xpub 描述当作备份；可以从签名端重新导出。

---

## 12. 测试计划

| 测试 | 预期 |
|---|---|
| 配对指纹不一致 | 拒绝配对 |
| `sigB` 无效 / 响应篡改 | 不广播，标记 `VERIFY_FAILED` |
| `signedTx` 的 to/value/data 与 draft 不一致 | 不广播，拒绝 |
| `signerAddress` 与 account.address 不一致 | 不广播 |
| `sigA` 无效 / requestId 重复 | 请求被签名端拒绝 |
| 请求过期 | `REQUEST_EXPIRED`，需要新 requestId |
| RPC 返回错误 chainId | 节点下线，切换备用 RPC |
| RPC 全部不可用 | 显示离线 / 错误，不显示假余额 |
| nonce 冲突 / 交易已广播 | 正确处理 `already known` / `nonce too low` |
| EIP-1559 链 / legacy 链 | 交易类型选择正确 |
| ERC-20 转账 / approve | calldata 正确，展示合约与金额 |
| 未知 token / 伪造 symbol | 标记未验证，显示合约地址 |
| 垃圾 token | 默认折叠 / 可隐藏 |
| WalletConnect 请求 | 显示 origin，转换请求，返回签名 |
| 用户取消等待 | 不再广播后续响应 |
| 签名端拒绝 | 显示 reasonCode，不广播 |
| 广播后 reorg | 状态回退 / 重新确认 |
| 卸载重装 Phone A | 重新配对，不丢资产 |
| 手机时间修改 | 过期校验依靠 requestId / 端到端协议 |
| dApp 伪造 origin | 仍然不自动签，由签名端复核 |

---

## 13. 实施顺序

| 阶段 | 内容 |
|---|---|
| 0 | 设计 token、协议接入、RPC 池、watch-only 数据模型 |
| 1 | 配对 + watch-only 导出；Ethereum / Base / Arbitrum / Optimism / Polygon；原生币 + ERC-20 余额；接收 |
| 2 | 发送 ETH / ERC-20；二维码 sign-request / sign-response 往返；响应校验；广播；活动状态 |
| 3 | 地址簿、链切换、RPC 设置、自定义 token、垃圾 token 过滤 |
| 4 | WalletConnect v2 / dApp 请求；EIP-712 / personal_sign；BLE 传输 |
| 5 | 更多 EVM 链；交易模拟（标注未验证）；法币估值 |
| 6 | 非 EVM 链、智能账户 session key、内置浏览器、推送通知 |

---

## 14. 默认参数与决策

| 项 | 默认 |
|---|---|
| MVP 链 | Ethereum、Base、Arbitrum One、Optimism、Polygon；Sepolia |
| 地址派生 | `m/44'/60'/0'/0/0`；EVM 链共用 |
| 身份密钥 | P-256，TEE / Secure Enclave |
| 请求有效期 | 300 秒 |
| 最大请求尺寸 | 64 KiB |
| RPC | 每链至少 2 个 endpoint；5 秒超时；`eth_chainId` 校验 |
| 余额刷新 | 前台 15 秒 / 手动刷新；显示缓存时间 |
| 二维码 | UR / bc-ur；BLE 为 Phase 2 |
| 签名端 | 默认单签名端；多签名端后置 |
| 助记词 | 主 App 不提供入口 |
| 法币估值 | 可选，标明价格来源，不参与安全判断 |
| dApp | WalletConnect v2 优先；内置浏览器后置 |
| App 锁 | 可选设备凭证 / 生物识别；不设支付 PIN |
| 通知 | 默认关闭；开启时不显示金额与地址 |

待定的产品决策：

- 默认 RPC 是内置供应商还是只允许用户自定义；
- 是否显示法币估值、使用哪家价格源；
- 是否允许添加多个签名端；
- dApp 浏览器是否作为独立页面，还是只支持 WalletConnect / 深度链接；
- 推送通知是否启用、如何避免隐私泄漏。

---

## 15. 验收清单

**配对 / watch-only：**

- [ ] 能显示并核对配对指纹；
- [ ] 能接收并验证 watch-only 描述；
- [ ] xpub 导出有隐私提示；
- [ ] 重新配对 / 重新导出可用。

**发送：**

- [ ] 显示完整地址 + EIP-55；
- [ ] 组装 EIP-1559 / legacy 正确；
- [ ] 二维码请求可被签名端扫描；
- [ ] 响应 `sigB` / signerAddress / signedTx 字段全部通过校验；
- [ ] 校验失败绝不广播；
- [ ] 广播状态与确认状态正确。

**安全：**

- [ ] 没有助记词 / 私钥输入入口；
- [ ] 本地没有 seed / 私钥 / KEK；
- [ ] RPC 异常时 fail closed；
- [ ] 签名端拒绝能正确显示且不广播；
- [ ] 不自动签名、不自动重试已取消请求。
