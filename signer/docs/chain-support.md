# 签名端链支持规划

- 版本：0.1
- 日期：2026-12-17
- 对应设备：Phone B（离线签名端）
- 关联文档：[签名端实现文档](signer-implementation.md)

---

## 1. 结论

当前签名端以 **EVM 兼容链**为主线：

- 使用 secp256k1 私钥，地址格式与派生路径统一（BIP32 `m/44'/60'/0'/0/0`）；
- 默认支持标准用户交易类型：legacy（type 0）、EIP-1559（type 2）；EIP-2930（type 1）可选；
- 签名必须带 chainId（EIP-155）；验证端拒绝非白名单链；
- 所有代币符号、decimals、链名称来自签名端本地 registry，不使用展示端提供的值；
- 非 EVM 链不在 MVP 范围，必须作为独立链模块实现。

智能账户（P-256）是独立路线：是否需要 P-256 预编译或合约验证器，按目标链确认。

---

## 2. 支持层级

### 2.1 Tier 1：MVP 推荐

| 链 | chainId | 说明 |
|---|---:|---|
| Ethereum Mainnet | 1 | 标准 EVM、EIP-1559 |
| Base | 8453 | OP Stack，标准 EVM 交易 |
| Arbitrum One | 42161 | 标准 EVM 交易 |
| OP Mainnet | 10 | OP Stack，标准 EVM 交易；注意系统交易类型 |
| Polygon PoS | 137 | 标准 EVM 交易 |
| Sepolia Testnet | 11155111 | 测试用 |

四个主网 L2 / EVM 网络先覆盖，足够验证：

- 二维码 / BLE 请求；
- EIP-1559 与 legacy 交易签名；
- ERC-20 transfer / approve；
- EIP-712 typed data；
- chainId 隔离与重放保护。

### 2.2 Tier 2：按需扩展

| 链 | chainId | 备注 |
|---|---:|---|
| BNB Smart Chain | 56 | 需验证 gas / 交易类型支持，registry 配置 |
| Avalanche C-Chain | 43114 | 需验证 EIP-1559 支持 |
| Gnosis | 100 | 标准 EVM |
| Linea | 59144 | 标准 EVM |
| Scroll | 534352 | 标准 EVM |
| zkSync Era | 324 | 有自定义交易类型，需单独解码模块 |
| Mantle | 5000 | 按链验证 |
| Blast | 81457 | 按链验证 |
| Celo | 42220 | 按链验证 |
| Unichain | 130 | 按链验证 |
| Ink | 57073 | 按链验证 |
| Berachain | 80094 | 按链验证 |
| World Chain | 480 | 按链验证 |
| Sei | 1329 | 按链验证 |

扩展原则：**链注册表里声明支持哪些交易类型，签名端只为已验证的类型解码和签名；未知类型拒绝。**

### 2.3 测试网

至少准备：

- Ethereum Sepolia：11155111
- Base Sepolia：84532
- Arbitrum Sepolia：421614
- OP Sepolia：11155420
- Polygon Amoy：80002
- Scroll Sepolia：534351
- Linea Sepolia：59141
- zkSync Sepolia：300

### 2.4 自定义 EVM 链

允许用户手动添加链时，必须填写：

- chainId；
- 链名称；
- 原生代币符号与 decimals；
- 是否支持 EIP-1559 / EIP-2930 / EIP-7702；
- 支持的交易类型列表。

手动添加的链默认高风险提示；不自动信任。未知链、未知交易类型一律拒绝。

### 2.5 智能账户（P-256）路线

- 需要目标链支持 P-256 验签：RIP-7212 / EIP-7951 预编译，或部署 Solidity P-256 验证器；
- 需要 ERC-4337 EntryPoint / bundler 和账户工厂；
- 需要目标链上部署账户合约；
- 建议先在 P-256 验证成本低的 L2 上试点，再扩展到其他链；
- 链上 gas、账户部署、paymaster 策略需单独评估。

### 2.6 非 EVM 链：不在 MVP

| 链/生态 | 曲线 | 额外工作 |
|---|---|---|
| Bitcoin | secp256k1 / Schnorr | PSBT、UTXO、BIP84/BIP86、sighash、找零 |
| Solana | Ed25519 | 派生路径、交易消息、blockhash 时效、无 chainId 重放模型 |
| Cosmos 生态 | secp256k1 | SignDoc、Protobuf、account number / sequence、bech32 |
| Tron | secp256k1 | Protobuf、地址格式、交易费模型 |
| TON / Sui / Aptos | Ed25519 等 | 独立派生、交易结构与签名规则 |

注意：YubiKey 5 NFC 不支持 secp256k1 原始签名；非 EVM 链也不在 YubiKey 的 PIV/FIDO2 签名能力范围内。接入这些链时，YubiKey 只能继续作为 seed 信封解锁因子，签名在 Phone B 内存中完成（或另换支持对应曲线的硬件签名器）。

---

## 3. 链注册表

建议使用签名、版本化的离线 `chain-registry.json`：

```json
{
  "version": 1,
  "chains": [
    {
      "chainId": 8453,
      "name": "Base",
      "nativeSymbol": "ETH",
      "nativeDecimals": 18,
      "txTypes": [0, 2],
      "eip1559": true,
      "eip2930": false,
      "eip7702": false,
      "p256Precompile": true,
      "entryPoint": "0x...",
      "explorer": "https://basescan.org"
    }
  ]
}
```

字段说明：

- `chainId`：EIP-155 chain ID，必填。
- `txTypes`：签名端已实现解码器的交易类型，未列出的类型拒绝。
- `eip1559`：是否允许 type 2；不支持的链走 legacy。
- `eip2930` / `eip7702`：可选交易类型。
- `p256Precompile`：智能账户路线用；按链核实，不要凭默认值。
- `nativeSymbol` / `nativeDecimals`：必须来自签名端可信 registry，不取展示端。
- `explorer`：仅作展示/复制链接用，签名端离线不访问。

更新方式：

- 随 App 发布内置；
- 可选通过离线二维码 / 文件导入签名数据包更新；
- 校验发布者签名与版本号；
- 更新失败继续使用旧版本；
- 不允许从展示端动态拉取链配置。

---

## 4. 签名端的链相关规则

1. **地址**：EVM 链统一使用 BIP32 路径 `m/44'/60'/0'/0/0` 及后续索引；地址跨 EVM 链相同。
2. **签名域**：EIP-155 / EIP-1559 必须带 chainId；EIP-712 的 domain chainId 必须与请求 chainId 一致。
3. **交易类型**：只签链注册表声明支持且签名端已实现解码器的类型；拒绝 OP deposit 0x7e、未知 type 113 等未支持类型。
4. **展示**：链名、原生币符号、 decimals、费用单位来自本地 registry；未知链显示 chainId 与原始数据。
5. **白名单**：每个钱包可启用/禁用链；默认只开启用户确认过的链。
6. **元数据**：代币符号和 decimals 来自签名端本地 token registry；未知代币显示合约地址和原始数值，不信任展示端。
7. **跨链重放**：交易签名包含 chainId；请求校验链白名单；不签没有 chainId 的 EOA 交易。

---

## 5. 结论摘要

- **能支持的链**：所有使用标准 EVM 交易格式的 secp256k1 链；MVP 先支持 Ethereum、Base、Arbitrum、Optimism、Polygon。
- **扩展方式**：链注册表 + 交易解码器；每加一条链，先验证交易类型、费用模型、P-256 预编译支持。
- **不建议现在做**：Bitcoin、Solana、Cosmos、Tron 等非 EVM 链；需要独立模块和单独安全评估。
- **智能账户**：取决于目标链的 P-256 验证和 4337 支持，不是普通 EVM 签名能力。

---

## 6. 如果要覆盖大部分主流链：模块化扩展路线

### 6.1 目标范围建议

| 层级 | 链 | 目标 |
|---|---|---|
| EVM 全量 | Ethereum、Base、Arbitrum、Optimism、Polygon、BNB Chain、Avalanche C、Gnosis、Linea、Scroll、zkSync Era、Mantle、Blast、Celo、Unichain、Ink、Berachain、World Chain、Sei 等 | 覆盖大部分 DeFi / L2 使用场景 |
| 非 EVM 第一优先 | Bitcoin、Solana、Tron、Cosmos | 覆盖主流非 EVM 资产 |
| 非 EVM 第二优先 | TON、Sui、Aptos、Near、XRP Ledger、Litecoin、Dogecoin、Bitcoin Cash | 扩展钱包覆盖率 |
| 高复杂度，后置 | Cardano、Polkadot、Starknet、Monero | 交易模型和曲线差异大，单独评估 |

### 6.2 架构：链适配器，不让链模块碰 seed

签名端从「EVM 专用」改成「链适配器 + 统一密钥核心」：

```
请求解析 → ChainAdapter.decode_tx() → ReviewModel → 用户确认
                                                   │
                                                   ▼
                                     密钥核心 derive(path) / sign_digest()
                                                   │
                                                   ▼
                                        ChainAdapter.encode_signed()
```

`ChainAdapter` 至少需要：

| 能力 | 说明 |
|---|---|
| `chain_id` / `network` | 链标识；非 EVM 链用独立链 ID 与网络参数 |
| `curve` | secp256k1 / ed25519 / sr25519 / Stark 等 |
| `derivation` | BIP44 / BIP84 / BIP86 / SLIP-0010 等路径规则 |
| `decode_tx` | 解析原始交易或 PSBT / SignDoc / 消息体 |
| `review` | 生成展示模型：转出、收入、手续费、授权、合约调用 |
| `signing_hash` | 按该链规则计算待签摘要 |
| `sign` | 调用密钥核心，使用对应曲线签名 |
| `encode_signed` | 组装最终交易字节 / 签名结果 |

**安全边界：ChainAdapter 只产生摘要和展示模型，不接触 seed / 私钥。**  
密钥核心只接受 `(curve, path, digest)` 并返回签名；不得把 seed 交给链模块。所有适配器静态编译进 App，不从网络或展示端加载动态模块。

### 6.3 曲线与派生

| 曲线 | 代表链 | 派生 / 注意 |
|---|---|---|
| secp256k1 | EVM、Bitcoin、Tron、Cosmos、LTC/DOGE/BCH | BIP32；不同链用不同 coin type / 地址编码 |
| ed25519 | Solana、TON、Sui、Aptos、Near、XRP（可选） | SLIP-0010（或各链专用规则）；签名前必须确认消息/交易格式 |
| sr25519 | Polkadot / Substrate | 需要 schnorrkel，后置 |
| Stark curve | Starknet | 需要 starknet 专用库，后置 |

**YubiKey 5 NFC 的限制不变：它只支持 P-256 / P-384 / RSA，不支持 secp256k1、ed25519、sr25519、Stark 原始签名。**

- EOA / 非 EVM 链：YubiKey 只负责解锁 seed 信封；对应曲线的私钥在 Phone B 内存中派生并签名，签完清零。
- 若要求「所有链都不让私钥进手机内存」，需要为各曲线提供对应的硬件签名器，或把该链做成链上智能账户（目前 P-256 方案只适用于 EVM AA 路线）。

### 6.4 离线签名端的额外信任问题

非 EVM 链通常需要展示端提供链上状态：

- Bitcoin：UTXO、prevout 金额、脚本、找零地址；
- Solana：recent blockhash、账户列表；
- Cosmos：account number、sequence、chain-id；
- Tron：账户资源 / 带宽 / 能量估算。

签名端无法离线验证这些状态。因此必须：

- 把这些字段标记为「由展示端提供，未离线验证」；
- 交易审核页仍显示最终输出与收款地址，要求用户核对；
- 重要链可加本地策略，例如固定找零地址、额度上限、地址簿；
- 请求中包含过期时间与 requestId，展示端与签名端都检查；
- 不因离线签名而宣称「无需信任展示端提供链上状态」。

### 6.5 分阶段实施

| 阶段 | 内容 | 风险 / 工作量 |
|---|---|---|
| 0 | EVM 标准链注册表 + type 0/2 + ERC-20/EIP-712 | 低；当前设计已覆盖 |
| 1 | EVM 特殊链：zkSync 自定义类型、OP deposit 拒绝、EIP-7702 授权解析 | 中；每个类型独立测试 |
| 2 | Bitcoin PSBT（P2WPKH/P2TR）、Solana、Tron、Cosmos | 高：PSBT/UTXO、blockhash 时效、Protobuf/SignDoc |
| 3 | TON、Sui、Aptos、Near、XRP、LTC/DOGE/BCH | 中高：各链交易格式与曲线 |
| 4 | Cardano、Polkadot、Starknet、Monero | 高：eUTXO、sr25519、Stark 曲线、隐私链 |

### 6.6 新增链的准入清单

- [ ] 有官方或公认测试向量；
- [ ] 交易解码器有负向测试和 fuzz；
- [ ] 地址编码与校验和实现独立测试；
- [ ] 签名摘要算法有独立复核；
- [ ] 费用模型、找零、重放保护已验证；
- [ ] 链注册表元数据（symbol/decimals/curve/path）已登记；
- [ ] 签名端 UI 能完整展示收款方、金额、手续费与链 ID；
- [ ] 至少一条测试网端到端跑通；
- [ ] 不引入网络依赖、远程插件或未经审计的加密库。

---

## 7. 山寨币 / Token 支持说明

先区分两类：

1. **Token**：在已支持的链上通过合约地址存在的资产，例如 ERC-20、TRC-20、SPL、Jetton。
2. **Altcoin L1**：独立主链，例如 DOGE、LTC、BCH、XRP、SOL、TRON、TON、Cardano。

### 7.1 EVM 链上的 ERC-20 / 山寨币

- 只要链已被 EVM 适配器支持，任意标准 ERC-20 合约都能通过合约地址接收和发送，不需要为每个币写链模块。
- 交易解码仍需识别 selector：`transfer`、`transferFrom`、`approve`、`increaseAllowance`、`permit` 等。
- **签名端不信任展示端提供的代币符号 / decimals**：
  - 签名端使用本地 token registry（随 App 内置或离线签名包更新）；
  - 未知 token 显示合约地址、原始数值、提醒「未知代币」；
  - 用户手动添加自定义 token 时，必须在签名端本地确认合约地址、symbol、decimals。
- 垃圾空投、假 symbol、伪装合约、恶意 `approve`、无限额度、Permit / Permit2 都要显示风险。
- Rebasing、fee-on-transfer、ERC-777 等非标准行为，签名端无法离线模拟；只能在展示时标注「未知 token 行为」。
- NFT（ERC-721 / ERC-1155）不属于 ERC-20 路径，需要独立解码器与展示。

### 7.2 非 EVM 链上的 Token

| 链 | Token 标准 | 额外工作 |
|---|---|---|
| Solana | SPL Token | 需要 Solana 交易适配器、关联 token account、decimals |
| Tron | TRC-20 | 需要 Tron 交易适配器与合约调用解码 |
| TON | Jetton | 需要 TON 消息 / cell 解码 |
| Sui / Aptos | Coin / Token | 需要对应链适配器 |
| Cosmos | 原生币 / IBC | 需要链适配器及 denom 元数据 |

Bitcoin 本身没有标准 ERC-20 式 token；BRC-20 / Runes 等属于单独协议，不建议作为早期支持范围。

### 7.3 Altcoin L1 的支持优先级

1. **EVM 生态**：BNB Chain、Polygon、Avalanche C、Gnosis、Linea、Scroll、zkSync Era 等，通过 EVM 适配器扩展。
2. **非 EVM 第一优先**：Bitcoin、Solana、Tron、Cosmos。
3. **第二优先**：TON、Sui、Aptos、Near、XRP、Litecoin、Dogecoin、Bitcoin Cash。
4. **高复杂度后置**：Cardano、Polkadot、Starknet、Monero。

### 7.4 结论

- **ERC-20 山寨币**：在已支持 EVM 链上可以支持，重点是 token registry、未知代币提示和垃圾 token 过滤。
- **Altcoin L1**：需要独立链适配器；不能因为「EVM 兼容」就自动支持。
- **不要承诺支持所有山寨币**：代币标准、合约行为、链的交易结构差异很大；只支持已验证的适配器和已登记的代币元数据。
