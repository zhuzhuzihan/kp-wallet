package com.kpwallet.signer.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kpwallet.signer.MessageKind
import com.kpwallet.signer.UiMessage
import com.kpwallet.signer.WalletAppState
import com.kpwallet.signer.core.NativeBridge
import java.util.Locale

private const val MAX_PIN_LENGTH = 16
private const val MIN_PIN_LENGTH = 8

@Composable
fun OnboardingScreen(state: WalletAppState) {
    ScreenColumn(
        title = "KP 离线签名端",
        subtitle = "Phone B 签名端原型 · 不申请任何权限（无 INTERNET）"
    ) {
        val msg = state.message
        if (msg != null) {
            NoticeCard(msg)
            Spacer(Modifier.height(12.dp))
        }
        KpCard {
            Text(
                "开始使用",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "创建新钱包会生成 24 词 BIP39 助记词（256-bit 熵）。助记词只在本机显示，不写入磁盘、不提供复制或分享。",
                color = KpColors.TextSecondary,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(14.dp))
            PrimaryButton(
                text = "创建新钱包（生成 24 词助记词）",
                onClick = { state.beginCreate() },
                enabled = !state.busy
            )
            Spacer(Modifier.height(10.dp))
            SecondaryButton(
                text = "恢复 24 词助记词",
                onClick = { state.beginRestore() },
                enabled = !state.busy
            )
        }
        Spacer(Modifier.height(12.dp))
        KpCard {
            Text(
                "原型范围",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "本增量只实现：钱包创建 / 助记词恢复、Keystore（StrongBox/TEE）AES-256-GCM 包装 k_tee、支付 PIN（Argon2id，Rust 核心）、本地加密信封、解锁与删除、诊断自检。\n\n不包含：扫码 / 相机、YubiKey / NFC、DEVICE_CREDENTIAL 认证与 attestation、签名请求解析与签名流程。",
                color = KpColors.TextSecondary,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )
        }
    }
}

@Composable
fun MnemonicScreen(state: WalletAppState) {
    var revealed by remember { mutableStateOf(false) }
    ScreenColumn(
        title = "创建钱包 · 备份助记词",
        subtitle = "24 个 BIP39 单词（256-bit 熵）· 按顺序抄写并离线保存",
        onBack = { state.cancelCreate() }
    ) {
        if (state.mnemonicWords.size != 24) {
            NoticeCard(UiMessage("助记词尚未生成或已被清除，请返回重新创建。", MessageKind.Error))
            Spacer(Modifier.height(12.dp))
            PrimaryButton("返回", { state.cancelCreate() })
            return@ScreenColumn
        }
        NoticeCard(
            UiMessage(
                "任何获得这 24 个单词的人都能控制钱包资产。本页不提供复制 / 分享 / 截图；助记词不会写入磁盘。按住下方区域显示，松开即重新遮蔽。",
                MessageKind.Info
            )
        )
        Spacer(Modifier.height(12.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(KpColors.Surface2)
                .border(
                    1.dp,
                    if (revealed) KpColors.Accent else KpColors.Border,
                    RoundedCornerShape(10.dp)
                )
                .pointerInput(Unit) {
                    detectTapGestures(
                        onPress = {
                            revealed = true
                            try {
                                tryAwaitRelease()
                            } finally {
                                revealed = false
                            }
                        }
                    )
                },
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = if (revealed) "松开隐藏助记词" else "按住显示助记词（松开隐藏）",
                color = if (revealed) KpColors.Accent else KpColors.TextSecondary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium
            )
        }
        Spacer(Modifier.height(12.dp))
        KpCard {
            Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                state.mnemonicWords.chunked(3).forEachIndexed { rowIdx, row ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        row.forEachIndexed { colIdx, word ->
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = String.format(Locale.US, "%02d", rowIdx * 3 + colIdx + 1),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = KpColors.TextMuted
                                )
                                Spacer(Modifier.width(5.dp))
                                Text(
                                    text = if (revealed) word else "••••••",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 13.sp,
                                    color = KpColors.Text,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        PrimaryButton(
            text = "我已抄写，开始确认",
            onClick = { state.beginBackupConfirmation() },
            enabled = !state.busy
        )
        Spacer(Modifier.height(10.dp))
        SecondaryButton(
            text = "取消并清除助记词",
            onClick = { state.cancelCreate() },
            enabled = !state.busy
        )
    }
}

@Composable
private fun OptionButton(
    text: String,
    selected: Boolean,
    correct: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val borderColor = when {
        selected && correct -> KpColors.Success
        selected -> KpColors.Danger
        else -> KpColors.Border
    }
    Box(
        modifier = modifier
            .height(48.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) KpColors.Surface else KpColors.Surface2)
            .border(1.dp, borderColor, RoundedCornerShape(8.dp))
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (enabled) KpColors.Text else KpColors.TextMuted,
            fontFamily = FontFamily.Monospace,
            fontSize = 14.sp
        )
    }
}

@Composable
fun BackupConfirmScreen(state: WalletAppState) {
    val questions = state.confirmQuestions
    val picked = remember(questions) { mutableStateListOf<Int?>(null, null, null) }
    var localError by remember { mutableStateOf<String?>(null) }

    ScreenColumn(
        title = "备份确认",
        subtitle = "从 4 个选项中选出每个位置的正确单词（3 题）",
        onBack = { state.backToMnemonic() }
    ) {
        if (questions.size != 3) {
            NoticeCard(UiMessage("确认题目尚未生成，请返回助记词页面重试。", MessageKind.Error))
            Spacer(Modifier.height(12.dp))
            PrimaryButton("返回", { state.backToMnemonic() })
            return@ScreenColumn
        }
        NoticeCard(
            UiMessage(
                "请凭抄写的助记词作答，不要依赖屏幕上的完整助记词。答错可以重试。",
                MessageKind.Info
            )
        )
        Spacer(Modifier.height(12.dp))
        questions.forEachIndexed { qi, question ->
            KpCard(modifier = Modifier.padding(bottom = 12.dp)) {
                Text(
                    text = "第 ${question.position + 1} 个单词是？",
                    color = KpColors.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.height(10.dp))
                question.options.chunked(2).forEachIndexed { rowIdx, pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        pair.forEachIndexed { colIdx, option ->
                            val optionIndex = rowIdx * 2 + colIdx
                            if (optionIndex < question.options.size) {
                                val isSelected = picked.getOrNull(qi) == optionIndex
                                OptionButton(
                                    text = option,
                                    selected = isSelected,
                                    correct = option == question.correct,
                                    enabled = !state.busy,
                                    onClick = {
                                        if (option == question.correct) {
                                            picked[qi] = optionIndex
                                            localError = null
                                        } else {
                                            picked[qi] = null
                                            localError = "第 ${question.position + 1} 个单词不正确，请核对后重试。"
                                        }
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                            } else {
                                Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
        val answered = picked.count { it != null }
        localError?.let {
            NoticeCard(UiMessage(it, MessageKind.Error))
            Spacer(Modifier.height(10.dp))
        }
        KpCard {
            Text(
                text = "已确认 $answered / 3",
                color = if (answered == 3) KpColors.Success else KpColors.TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "3 个位置全部正确后，才能设置支付 PIN 并写入加密信封。",
                color = KpColors.TextMuted,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
        }
        Spacer(Modifier.height(12.dp))
        PrimaryButton(
            text = "确认并设置支付 PIN",
            onClick = { state.confirmBackupComplete() },
            enabled = answered == 3 && !state.busy
        )
        Spacer(Modifier.height(10.dp))
        TextButton(onClick = { state.backToMnemonic() }) {
            Text("返回查看助记词", color = KpColors.Info, fontSize = 13.sp)
        }
    }
}

@Composable
fun RestoreScreen(state: WalletAppState) {
    var input by remember { mutableStateOf("") }
    val normalized = NativeBridge.normalizeMnemonic(input)
    val count = if (normalized.isEmpty()) 0 else normalized.split(" ").filter { it.isNotEmpty() }.size

    ScreenColumn(
        title = "恢复钱包",
        subtitle = "输入 24 个 BIP39 单词（空格分隔，顺序一致）",
        onBack = { state.cancelRestore() }
    ) {
        NoticeCard(
            UiMessage(
                "校验通过后需要设置新的支付 PIN，并创建新的 Keystore 信封。旧信封不会被解密；新信封原子写入成功后才替换旧文件。",
                MessageKind.Info
            )
        )
        Spacer(Modifier.height(12.dp))
        val msg = state.message
        if (msg != null) {
            NoticeCard(msg)
            Spacer(Modifier.height(12.dp))
        }
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("24 词助记词") },
            placeholder = { Text("word1 word2 … word24") },
            minLines = 5,
            maxLines = 8,
            enabled = !state.busy,
            shape = RoundedCornerShape(8.dp)
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "已输入 $count 个单词（需要 24 个）",
            color = if (count == 24) KpColors.Success else KpColors.TextSecondary,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(14.dp))
        PrimaryButton(
            text = "校验助记词",
            onClick = { state.submitRestore(input) },
            enabled = count > 0 && !state.busy
        )
        Spacer(Modifier.height(10.dp))
        SecondaryButton(
            text = "取消",
            onClick = { state.cancelRestore() },
            enabled = !state.busy
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = "输入内容不会写入日志或磁盘；校验只在内存与 Rust 核心中进行。",
            color = KpColors.TextMuted,
            fontSize = 11.sp,
            lineHeight = 16.sp
        )
    }
}

@Composable
fun PinSetupScreen(state: WalletAppState) {
    val isRestore = state.pendingRestore
    var stage by remember { mutableStateOf(0) }
    var first by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }

    val current = if (stage == 0) first else confirm
    val setCurrent: (String) -> Unit = { value ->
        if (stage == 0) first = value else confirm = value
    }

    ScreenColumn(
        title = if (isRestore) "设置支付 PIN（恢复钱包）" else "设置支付 PIN",
        subtitle = "至少 8 位数字 · 自绘数字键盘，不调用系统输入法",
        onBack = { state.cancelPinSetup() }
    ) {
        NoticeCard(
            UiMessage(
                "支付 PIN 是钱包支付层的知识因子（进入 Argon2id 派生），与手机锁屏密码、YubiKey PIN 相互独立，请勿复用。忘记支付 PIN 只能使用助记词恢复。",
                MessageKind.Info
            )
        )
        Spacer(Modifier.height(12.dp))
        KpCard {
            Text(
                text = if (stage == 0) "第 1 步：输入支付 PIN" else "第 2 步：再次输入以确认",
                color = KpColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = if (stage == 0) {
                    "已输入 ${first.length} 位（至少 $MIN_PIN_LENGTH 位，最多 $MAX_PIN_LENGTH 位）"
                } else {
                    "再次输入 ${confirm.length} 位以确认"
                },
                color = KpColors.TextSecondary,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(14.dp))
            PinDots(length = current.length, max = MAX_PIN_LENGTH)
            Spacer(Modifier.height(12.dp))
            Text(
                text = if (isRestore) {
                    "确认后：创建新 Keystore 包装并加密助记词（新信封替换旧信封）。"
                } else {
                    "确认后：Keystore 包装 k_tee + Argon2id 派生 KEK + AES-256-GCM 封装助记词，原子写入本地信封。"
                },
                color = KpColors.TextMuted,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
        val shown = localError?.let { UiMessage(it, MessageKind.Error) } ?: state.message
        if (shown != null) {
            Spacer(Modifier.height(12.dp))
            NoticeCard(shown)
        }
        Spacer(Modifier.height(14.dp))
        PinKeypad(
            enabled = !state.busy,
            onDigit = { digit ->
                if (current.length < MAX_PIN_LENGTH) {
                    localError = null
                    setCurrent(current + digit)
                }
            },
            onBackspace = {
                if (current.isNotEmpty()) setCurrent(current.dropLast(1))
            },
            onClear = {
                localError = null
                setCurrent("")
            }
        )
        Spacer(Modifier.height(14.dp))
        PrimaryButton(
            text = if (stage == 0) "下一步" else "确认并创建钱包",
            onClick = {
                if (stage == 0) {
                    localError = null
                    if (first.length < MIN_PIN_LENGTH) {
                        localError = "支付 PIN 至少 $MIN_PIN_LENGTH 位数字。"
                    } else {
                        stage = 1
                        confirm = ""
                    }
                } else {
                    if (confirm != first) {
                        localError = "两次输入不一致，请重新输入确认。"
                        confirm = ""
                    } else {
                        localError = null
                        state.setupWalletWithPin(confirm)
                    }
                }
            },
            enabled = current.length >= MIN_PIN_LENGTH && !state.busy
        )
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = { state.cancelPinSetup() }, enabled = !state.busy) {
            Text("取消并返回（清除助记词状态）", color = KpColors.TextSecondary, fontSize = 12.sp)
        }
    }
}
