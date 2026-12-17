# 人工核验关卡

每个增量对应一个核验清单。流程固定：

1. 开发分支完成实现，提交 PR。
2. GitHub Actions 跑完全部质量门禁（见 [docs/ci.md](../ci.md)）。
3. 独立 reviewer 复核后，人工按清单逐项核验并在 PR 上 approve。
4. 只有人工 approve 且 required checks 全绿，才允许合并到 `main`。
5. 合并后才开启下一增量。

| 增量 | 文档 | 状态 |
|---|---|---|
| Phase 0 · Increment 1（信封核心 / CBOR / 协议 / CI） | [phase-0-increment-1.md](phase-0-increment-1.md) | 已合并（`26d89e5`） |
| Phase 0 · Increment 2（BIP39/BIP32 / 地址 / RLP / EIP-155/1559） | [phase-0-increment-2.md](phase-0-increment-2.md) | 已合并（`7e81ecd`） |
| Phase 0 · Android 签名端 A1（Compose 原型 + JNI + Keystore 信封） | [phase-0-android-signer-1.md](phase-0-android-signer-1.md) | 待人工核验 |
