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
