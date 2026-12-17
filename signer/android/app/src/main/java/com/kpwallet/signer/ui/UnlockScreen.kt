package com.kpwallet.signer.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kpwallet.signer.MessageKind
import com.kpwallet.signer.UiMessage
import com.kpwallet.signer.WalletAppState
import kotlinx.coroutines.delay

private const val MIN_UNLOCK_PIN = 8
private const val MAX_UNLOCK_PIN = 16

@Composable
fun UnlockScreen(state: WalletAppState) {
    val meta = state.envelopeMeta
    if (meta == null) {
        ScreenColumn(title = "解锁钱包", subtitle = "本地信封不可用") {
            val msg = state.message ?: UiMessage(
                "本地信封损坏或无法解析（INVALID_ENVELOPE）。旧文件不会被覆盖；只能使用助记词恢复。",
                MessageKind.Error
            )
            NoticeCard(msg)
            Spacer(Modifier.height(14.dp))
            PrimaryButton(
                text = "使用助记词恢复（创建新信封）",
                onClick = { state.beginRestore() },
                enabled = !state.busy
            )
        }
        return
    }

    var pin by remember { mutableStateOf("") }
    var askRecover by remember { mutableStateOf(false) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    // Backgrounding increments inputEpoch: drop any partially typed PIN.
    LaunchedEffect(state.inputEpoch) {
        pin = ""
    }
    LaunchedEffect(state.backoffUntil) {
        while (true) {
            nowMs = System.currentTimeMillis()
            if (nowMs >= state.backoffUntil) break
            delay(250L)
        }
    }
    val backoffSec = if (state.backoffUntil > nowMs) {
        (state.backoffUntil - nowMs + 999L) / 1000L
    } else {
        0L
    }
    val locked = backoffSec > 0L

    ScreenColumn(
        title = "解锁钱包",
        subtitle = "${meta.label} · 离线 · Keystore 包装 + 支付 PIN（原型）"
    ) {
        KpCard {
            Text(
                text = meta.label,
                color = KpColors.Text,
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(4.dp))
            MonoText(meta.walletId, fontSize = 12, lineHeight = 18, color = KpColors.TextSecondary)
            Spacer(Modifier.height(10.dp))
            Text(
                text = "解锁流程：自绘 PIN 键盘 → AndroidKeyStore 解包 k_tee → NativeCore.unlockWallet（Argon2id + AES-256-GCM 解密 + 地址一致性校验）。",
                color = KpColors.TextMuted,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
        val msg = state.message
        if (msg != null) {
            Spacer(Modifier.height(12.dp))
            NoticeCard(msg)
        }
        if (locked) {
            Spacer(Modifier.height(12.dp))
            NoticeCard(
                UiMessage(
                    "连续失败退避中：请等待 $backoffSec 秒后再试。退避期间键盘已锁定。",
                    MessageKind.Error
                )
            )
        }
        Spacer(Modifier.height(12.dp))
        KpCard {
            Text(
                text = "输入支付 PIN",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "已输入 ${pin.length} 位（至少 $MIN_UNLOCK_PIN 位）",
                color = KpColors.TextSecondary,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(14.dp))
            PinDots(length = pin.length, max = MAX_UNLOCK_PIN)
        }
        Spacer(Modifier.height(12.dp))
        PinKeypad(
            enabled = !state.busy && !locked,
            onDigit = { digit ->
                if (pin.length < MAX_UNLOCK_PIN) pin += digit
            },
            onBackspace = { if (pin.isNotEmpty()) pin = pin.dropLast(1) },
            onClear = { pin = "" }
        )
        Spacer(Modifier.height(12.dp))
        PrimaryButton(
            text = if (locked) "退避中（$backoffSec 秒）" else "解锁",
            onClick = {
                val candidate = pin
                pin = ""
                state.attemptUnlock(candidate)
            },
            enabled = pin.length >= MIN_UNLOCK_PIN && !state.busy && !locked
        )
        Spacer(Modifier.height(14.dp))
        TextButton(onClick = { askRecover = true }, enabled = !state.busy) {
            Text("使用助记词恢复（旧信封将被新信封替换）", color = KpColors.Info, fontSize = 13.sp)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Keystore 密钥不可用（卸载重装 / 密钥失效）或信封损坏时，旧信封无法解密，只能使用助记词恢复。",
            color = KpColors.TextMuted,
            fontSize = 11.sp,
            lineHeight = 16.sp
        )
    }

    if (askRecover) {
        AlertDialog(
            onDismissRequest = { askRecover = false },
            containerColor = KpColors.Surface,
            titleContentColor = KpColors.Text,
            textContentColor = KpColors.TextSecondary,
            title = { Text("使用助记词恢复？") },
            text = {
                Text(
                    "旧信封不会被解密。恢复流程会：校验 24 词助记词 → 设置新的支付 PIN → 创建新的 Keystore 包装 → 原子写入新信封替换旧文件。\n\n如果只是忘记支付 PIN，恢复后地址不变，但需要重新设置支付 PIN；旧信封将无法再解密。"
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    askRecover = false
                    state.beginRestore()
                }) {
                    Text("继续恢复", color = KpColors.Info)
                }
            },
            dismissButton = {
                TextButton(onClick = { askRecover = false }) {
                    Text("取消", color = KpColors.TextSecondary)
                }
            }
        )
    }
}
