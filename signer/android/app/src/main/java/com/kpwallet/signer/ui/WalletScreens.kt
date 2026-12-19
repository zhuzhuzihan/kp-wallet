package com.kpwallet.signer.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kpwallet.signer.BuildConfig
import com.kpwallet.signer.MessageKind
import com.kpwallet.signer.UiMessage
import com.kpwallet.signer.WalletAppState
import com.kpwallet.signer.vault.KeystoreVault

@Composable
fun HomeScreen(state: WalletAppState) {
    val meta = state.envelopeMeta
    var showDelete by remember { mutableStateOf(false) }
    val address = state.addressEip55.ifBlank { meta?.address ?: "" }
    val path = state.path.ifBlank { meta?.path ?: "m/44'/60'/0'/0/0" }

    ScreenColumn(
        title = "钱包",
        subtitle = "离线签名端 · 单钱包单账户（原型）"
    ) {
        val msg = state.message
        if (msg != null) {
            NoticeCard(msg)
            Spacer(Modifier.height(12.dp))
        }
        KpCard {
            Text(
                text = meta?.label ?: "Main Wallet",
                color = KpColors.Text,
                fontSize = 19.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Badge("离线", KpColors.Info)
                Spacer(Modifier.width(8.dp))
                Badge("Keystore 包装 + 支付 PIN（原型）", KpColors.Accent)
            }
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (state.backupConfirmedThisSession) {
                    Badge("备份：已确认（本次会话）", KpColors.Success)
                } else {
                    Badge("备份：未确认（本次会话）", KpColors.Warning)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        KpCard {
            Text("EIP-55 地址（完整 42 字符）", color = KpColors.TextMuted, fontSize = 11.sp)
            Spacer(Modifier.height(6.dp))
            MonoText(
                text = address,
                fontSize = 14,
                lineHeight = 22,
                color = KpColors.Text,
                weight = FontWeight.Medium
            )
            Spacer(Modifier.height(12.dp))
            Text("派生路径", color = KpColors.TextMuted, fontSize = 11.sp)
            Spacer(Modifier.height(4.dp))
            MonoText(path, fontSize = 13, lineHeight = 19, color = KpColors.Text)
            Spacer(Modifier.height(10.dp))
            Text(
                text = "地址由 NativeCore.unlockWallet 解密信封后派生，并与信封 meta.address 比对一致。",
                color = KpColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
        }
        Spacer(Modifier.height(12.dp))
        KpCard {
            Text(
                text = "密钥与存储（非敏感元数据）",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            KeyValueRow("硬件安全等级（本次会话）", state.securityLevelUsed.ifBlank { meta?.securityLevel ?: "unknown" })
            KeyValueRow("钱包 ID", meta?.walletId ?: state.walletId, mono = true)
            KeyValueRow("信封模式", meta?.mode ?: "tee+pin", mono = true)
            KeyValueRow("Keystore alias", meta?.keyAlias ?: KeystoreVault.ALIAS, mono = true)
            KeyValueRow(
                "备份确认状态",
                if (state.backupConfirmedThisSession) "已确认（本次会话）" else "未确认（本次会话）"
            )
        }
        Spacer(Modifier.height(16.dp))
        PrimaryButton(
            text = "诊断",
            onClick = { state.openDiagnostics() },
            enabled = !state.busy
        )
        Spacer(Modifier.height(10.dp))
        SecondaryButton(
            text = "设置",
            onClick = { state.openSettings() },
            enabled = !state.busy
        )
        Spacer(Modifier.height(10.dp))
        SecondaryButton(
            text = "锁定",
            onClick = { state.lock() },
            enabled = !state.busy
        )
        Spacer(Modifier.height(10.dp))
        SecondaryButton(
            text = "删除钱包…",
            onClick = { showDelete = true },
            enabled = !state.busy,
            color = KpColors.Danger
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = "原型不显示余额、行情，不连接 dApp，不内置浏览器，不发起网络请求。",
            color = KpColors.TextMuted,
            fontSize = 11.sp,
            lineHeight = 16.sp
        )
    }

    if (showDelete) {
        DeleteWalletDialog(state = state, onDismiss = { showDelete = false })
    }
}

@Composable
fun DiagnosticsScreen(state: WalletAppState) {
    val diag = state.diagnostics
    ScreenColumn(
        title = "诊断",
        subtitle = "本地静态检查 + NativeCore.selfTest()",
        onBack = { state.openHome() }
    ) {
        PrimaryButton(
            text = if (state.diagnosticsLoading) "刷新中…" else "刷新诊断",
            onClick = { state.refreshDiagnostics() },
            enabled = !state.diagnosticsLoading && !state.busy
        )
        Spacer(Modifier.height(12.dp))
        val msg = state.message
        if (msg != null) {
            NoticeCard(msg)
            Spacer(Modifier.height(12.dp))
        }
        if (diag == null) {
            KpCard {
                Text(
                    text = "尚未取得诊断结果（可点击「刷新诊断」重试）。",
                    color = KpColors.TextSecondary,
                    fontSize = 13.sp
                )
            }
            return@ScreenColumn
        }

        KpCard {
            Text(
                text = "硬件与 Keystore",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            KeyValueRow(
                "StrongBox 特性",
                if (diag.strongBoxFeature) "可用（android.hardware.strongbox_keystore）" else "不可用"
            )
            KeyValueRow("请求的安全等级", diag.requestedLevel)
            KeyValueRow(
                "Keystore alias",
                if (diag.alias.exists) "${KeystoreVault.ALIAS}（存在）" else "${KeystoreVault.ALIAS}（不存在）"
            )
            KeyValueRow(
                "别名密钥信息",
                if (diag.alias.exists) {
                    "${diag.alias.keyAlgorithm.ifBlank { "unknown" }} / ${diag.alias.keySize} bit"
                } else {
                    "未创建"
                }
            )
            KeyValueRow("别名安全等级", diag.alias.securityLevel)
            KeyValueRow(
                "认证约束",
                "未启用（原型）：未设置 DEVICE_CREDENTIAL / CryptoObject / attestation；下一增量加入"
            )
        }
        Spacer(Modifier.height(12.dp))

        KpCard {
            Text(
                text = "设备与权限",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            KeyValueRow("设备", "${diag.manufacturer} ${diag.model}")
            KeyValueRow("Android SDK", "Android ${diag.release}（API ${diag.sdkInt}）")
            KeyValueRow("应用版本", "${diag.appVersion}（${BuildConfig.APPLICATION_ID}）", mono = false)
            KeyValueRow(
                "请求权限（requestedPermissions）",
                if (diag.permissions.isEmpty()) "无（0 项）" else diag.permissions.joinToString("\n")
            )
            KeyValueRow(
                "INTERNET 权限",
                if (diag.permissions.contains("android.permission.INTERNET")) "已申请（异常）" else "未申请"
            )
            KeyValueRow(
                "本地信封文件",
                if (diag.envelopePresent) "存在 · ${diag.envelopeSize} 字节（noBackupFilesDir）" else "不存在"
            )
        }
        Spacer(Modifier.height(12.dp))

        KpCard {
            Text(
                text = "NativeCore.selfTest()",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = diag.selfTestSummary,
                color = if (diag.selfTestOk) KpColors.Success else KpColors.Danger,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(8.dp))
            MonoText(
                text = diag.selfTestJson,
                fontSize = 11,
                lineHeight = 16,
                color = if (diag.selfTestOk) KpColors.Text else KpColors.Danger
            )
        }
        Spacer(Modifier.height(12.dp))

        KpCard {
            Text(
                text = "运行时加固（原型）",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "• FLAG_SECURE：禁止截屏 / 录屏 / 最近任务快照\n" +
                    "• API 31+：setHideOverlayWindows(true)；API 33+：setRecentsScreenshotEnabled(false)\n" +
                    "• ComposeView / decorView 级别 filterTouchesWhenObscured=true（Compose 无逐控件 modifier）\n" +
                    "• 无 WebView、无 analytics / 遥测、无远程配置、无网络权限\n" +
                    "• 助记词 / PIN 不写日志、不写 SharedPreferences、不复制到剪贴板\n" +
                    "• 进入后台即清除解锁状态并回到 PIN 锁屏；初始化中的助记词状态清除",
                color = KpColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }
    }
}

@Composable
fun SettingsScreen(state: WalletAppState) {
    var showDelete by remember { mutableStateOf(false) }
    ScreenColumn(
        title = "设置",
        subtitle = "最小设置（原型只读说明 + 删除钱包）",
        onBack = { state.openHome() }
    ) {
        KpCard {
            Text(
                text = "关于",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            KeyValueRow("应用", "KP 离线签名端")
            KeyValueRow("版本", "${BuildConfig.VERSION_NAME}（${BuildConfig.VERSION_CODE}）")
            KeyValueRow("包名", BuildConfig.APPLICATION_ID, mono = true)
            KeyValueRow("设备角色", "Phone B（离线签名端 / 授权端）")
            KeyValueRow("当前范围", "单钱包 · 单账户 index 0 · Mode A（StrongBox/TEE + 支付 PIN）原型")
        }
        Spacer(Modifier.height(12.dp))

        KpCard {
            Text(
                text = "本增量未包含",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "• 扫码 / 相机 / QR 回传\n" +
                    "• YubiKey 5 NFC（FIDO2 hmac-secret / PIV）\n" +
                    "• DEVICE_CREDENTIAL + CryptoObject + Key Attestation 校验\n" +
                    "• 签名请求解析、交易审核展示、盲签防护与签名流程\n" +
                    "• 多钱包、地址簿、活动记录、链白名单、BLE / 配对\n" +
                    "• 修改支付 PIN、备份导出 / 导入",
                color = KpColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }
        Spacer(Modifier.height(12.dp))

        KpCard(borderColor = KpColors.Danger.copy(alpha = 0.55f)) {
            Text(
                text = "危险操作",
                color = KpColors.Danger,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "删除本地信封与 Keystore 包装密钥（alias ${KeystoreVault.ALIAS}），回到未初始化状态。删除后只能使用助记词恢复。",
                color = KpColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
            Spacer(Modifier.height(12.dp))
            SecondaryButton(
                text = "删除钱包…",
                onClick = { showDelete = true },
                enabled = !state.busy,
                color = KpColors.Danger
            )
        }
    }

    if (showDelete) {
        DeleteWalletDialog(state = state, onDismiss = { showDelete = false })
    }
}

@Composable
fun DeleteWalletDialog(state: WalletAppState, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = KpColors.Surface,
        titleContentColor = KpColors.Text,
        textContentColor = KpColors.TextSecondary,
        title = { Text("删除钱包？") },
        text = {
            Text(
                "将删除：\n" +
                    "• 本地信封 kp-wallet-envelope.json（noBackupFilesDir）\n" +
                    "• AndroidKeyStore alias kp-wallet-tee-v1\n\n" +
                    "不会删除：纸质助记词、已导出的信封副本、旧设备备份。\n" +
                    "删除后只能使用助记词恢复。此操作不可撤销。"
            )
        },
        confirmButton = {
            TextButton(onClick = {
                onDismiss()
                state.deleteWallet()
            }) {
                Text("确认删除", color = KpColors.Danger)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消", color = KpColors.TextSecondary)
            }
        }
    )
}
