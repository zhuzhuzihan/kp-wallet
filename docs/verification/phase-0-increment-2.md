# Phase 0 · Increment 2 — Human Verification Gate

- 状态：等待人工核验（CI 通过 + Reviewer 复核后填写结论）
- 分支：`feat/phase0-increment-2` → `main`
- 设计依据：[DEVELOPMENT.md](../../DEVELOPMENT.md) §5.1/§6 Phase 0、[signer-implementation.md](../../signer/docs/signer-implementation.md) §3.5/§15、[chain-support.md](../../signer/docs/chain-support.md)
- 前置增量：Increment 1 已合并（merge `26d89e5`）

## 1. 本增量范围

| 项 | 交付物 | 是否本增量 |
|---|---|---|
| BIP39 24 词生成 / 校验 / seed（PBKDF2-HMAC-SHA512） | `wallet-chain::mnemonic` | 是 |
| BIP32 secp256k1 派生（hardened / normal、路径解析） | `wallet-chain::bip32` | 是 |
| EVM 地址（Keccak-256）+ EIP-55 校验和 / 解析 | `wallet-chain::address` | 是 |
| 规范 RLP 编码 | `wallet-chain::rlp` | 是 |
| EIP-155 legacy 签名、EIP-1559 type-2 签名、txHash、恢复签名者 | `wallet-chain::tx` | 是 |
| EIP-712 typed data | 下一增量 | 否 |
| 交易解码 / ERC-20 / viewerSummary 实对照 / index↔path 强制绑定 | 下一增量 | 否 |
| 硬件真机（YubiKey / StrongBox / Secure Enclave） | 独立验证计划 | 否 |

## 2. 核验前置条件

- [ ] PR 全部 required checks 绿色（`fmt` / `clippy` / `test` / `schema` / `supply-chain` / `lockfile`）
- [ ] `Cargo.lock` 已更新并提交（含 `wallet-chain` 依赖）
- [ ] `cargo test --workspace --all-targets` 全部通过（当前基线：134 项：cbor 23 / chain 33 / core 47 / protocol 31）
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` 通过
- [ ] `cargo-deny` 通过（p256/p256-adjacent k256 依赖不引入新 advisory）
- [ ] 独立 Reviewer 复核报告通过

## 3. 派生核验（BIP39 / BIP32 / 地址）

- [ ] BIP39 官方向量：32 字节全 0 熵 → 23×`abandon` + `art`；passphrase `TREZOR` 的 64 字节 seed 精确匹配
- [ ] BIP39 校验和错误 / 非 24 词 / 非法词拒绝；钱包路径使用 `validate_mnemonic` + `mnemonic_to_seed_24`（`mnemonic_to_seed` 仅向量/测试 helper，D12）
- [ ] BIP32 官方 vector 1：seed `000102030405060708090a0b0c0d0e0f`，`m/0'` 私钥 `edb2e14f...a0afea`、链码 `47fdacbd...236141`
- [ ] 路径解析严格：仅 `m/...`，支持 `'` 硬化，拒绝非法段 / 空段 / 负索引
- [ ] Hardhat mnemonic `test×11 + junk`，`m/44'/60'/0'/0/0` → `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`
- [ ] EIP-55 官方向量全部通过；混合大小写校验和错误拒绝；全小写/全大写接受
- [ ] 私钥、seed、链码 `Zeroize`（drop 清零）；`Debug` 脱敏；错误不含秘密
- [ ] 无 `unsafe`

## 4. 签名核验（RLP / EIP-155 / EIP-1559）

- [ ] RLP 规范：单字节 <0x80 原样；短/长字符串与列表前缀；整数最短大端、0 编码为空串；无前导零
- [ ] EIP-155 官方向量：key `4646...46`、nonce 9、gasPrice 20 gwei、gasLimit 21000、to `0x3535...`、value 1 ETH、chainId 1 → raw 精确等于 `0xf86c09...6a3b6d83`
- [ ] EIP-155 `v = 2*chainId + 35 + recid`；`chain_id == 0` 拒绝
- [ ] EIP-1559：`0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, yParity, r, s])`
- [ ] EIP-1559：`maxFeePerGas < maxPriorityFeePerGas` 拒绝；accessList 编码正确（空列表与非空项）
- [ ] `yParity ∈ {0,1}`；r/s 非零；low-S 强制；高-S 拒绝
- [ ] txHash = keccak256(raw signed bytes)（两种类型）
- [ ] `recover_signer` 从摘要 + 签名恢复地址，等于私钥对应地址；错误 yParity/r/s 拒绝
- [ ] RFC6979 确定性：同一输入两次签名结果一致
- [ ] 签名后对临时 key 材料清零（如适用）

## 5. 冻结决议确认

- [ ] 已确认下一增量义务：EIP-712、交易解码、ERC-20、`account.index`↔`path` 强制绑定、viewerSummary 实对照、Phone A 必须调用 `validate_response_for_request` + `verify_sig_b`

## 6. 人工核验结论

- 核验人：________________
- 日期：________________
- 结论：`[ ] 通过，允许合并` / `[ ] 退回修改（见 PR 评论）`
- 备注：

> 合并前必须由人工核验本清单并在 PR 上 approve；CI 不自动合并。合并后才开始下一增量（EIP-712 + 交易解码 + ERC-20 + 绑定集成）。
