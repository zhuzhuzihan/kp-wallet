package com.kpwallet.signer.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kpwallet.signer.MessageKind
import com.kpwallet.signer.UiMessage

/**
 * Standard screen frame: optional back action, title, subtitle, then a
 * vertically scrollable content column.
 */
@Composable
fun ScreenColumn(
    title: String,
    subtitle: String? = null,
    onBack: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp)) {
        Spacer(Modifier.height(10.dp))
        if (onBack != null) {
            TextButton(
                onClick = onBack,
                contentPadding = PaddingValues(horizontal = 0.dp, vertical = 4.dp)
            ) {
                Text("返回", color = KpColors.Info, fontSize = 14.sp)
            }
        } else {
            Spacer(Modifier.height(8.dp))
        }
        Text(
            text = title,
            style = MaterialTheme.typography.headlineSmall,
            color = KpColors.Text
        )
        if (subtitle != null) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = KpColors.TextSecondary
            )
        }
        Spacer(Modifier.height(14.dp))
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        ) {
            content()
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
fun Badge(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(KpColors.Surface2)
            .border(1.dp, color.copy(alpha = 0.55f), RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            lineHeight = 14.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
fun KpCard(
    modifier: Modifier = Modifier,
    borderColor: Color = KpColors.Border,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(KpColors.Surface)
            .border(1.dp, borderColor, RoundedCornerShape(10.dp))
            .padding(16.dp),
        content = content
    )
}

@Composable
fun MonoText(
    text: String,
    modifier: Modifier = Modifier,
    fontSize: Int = 14,
    lineHeight: Int = 21,
    color: Color = KpColors.Text,
    weight: FontWeight = FontWeight.Normal
) {
    Text(
        text = text,
        modifier = modifier,
        color = color,
        fontSize = fontSize.sp,
        lineHeight = lineHeight.sp,
        fontFamily = FontFamily.Monospace,
        fontWeight = weight,
        letterSpacing = 0.2.sp
    )
}

@Composable
fun NoticeCard(message: UiMessage, modifier: Modifier = Modifier) {
    val color = if (message.kind == MessageKind.Error) KpColors.Danger else KpColors.Info
    val label = if (message.kind == MessageKind.Error) "错误" else "提示"
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(KpColors.Surface2)
            .border(1.dp, color.copy(alpha = 0.55f), RoundedCornerShape(8.dp))
            .padding(12.dp)
    ) {
        Text(label, color = color, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(4.dp))
        Text(message.text, color = KpColors.Text, fontSize = 13.sp, lineHeight = 19.sp)
    }
}

@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Button(
        onClick = onClick,
        modifier = modifier.fillMaxWidth().height(54.dp),
        enabled = enabled,
        shape = RoundedCornerShape(10.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = KpColors.Accent,
            contentColor = KpColors.OnAccent,
            disabledContainerColor = KpColors.Surface2,
            disabledContentColor = KpColors.TextMuted
        )
    ) {
        Text(text, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    color: Color = KpColors.Text
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier.fillMaxWidth().height(50.dp),
        enabled = enabled,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, if (enabled) KpColors.Border else KpColors.Border.copy(alpha = 0.5f)),
        colors = ButtonDefaults.outlinedButtonColors(
            contentColor = color,
            disabledContentColor = KpColors.TextMuted
        )
    ) {
        Text(text, style = MaterialTheme.typography.labelLarge)
    }
}

/** Row of 16 dots showing how many PIN digits have been entered. */
@Composable
fun PinDots(length: Int, modifier: Modifier = Modifier, max: Int = 16) {
    Row(
        modifier = modifier,
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        for (i in 0 until max) {
            Box(
                modifier = Modifier
                    .padding(horizontal = 3.dp)
                    .size(9.dp)
                    .clip(CircleShape)
                    .background(if (i < length) KpColors.Accent else KpColors.Surface2)
                    .border(
                        1.dp,
                        if (i < length) KpColors.Accent else KpColors.Border,
                        CircleShape
                    )
            )
        }
    }
}

/**
 * Custom in-app numeric keypad. No system keyboard / IME is ever attached to a
 * PIN field; digits are only held in Compose state for the current screen.
 */
@Composable
fun PinKeypad(
    enabled: Boolean,
    onDigit: (Char) -> Unit,
    onBackspace: () -> Unit,
    onClear: () -> Unit,
    modifier: Modifier = Modifier
) {
    val rows = listOf(
        listOf("1", "2", "3"),
        listOf("4", "5", "6"),
        listOf("7", "8", "9"),
        listOf("清空", "0", "退格")
    )
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        for (row in rows) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                for (key in row) {
                    val isDigit = key.length == 1
                    val action: () -> Unit = when (key) {
                        "清空" -> onClear
                        "退格" -> onBackspace
                        else -> ({ onDigit(key[0]) })
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(58.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (isDigit) KpColors.Surface2 else KpColors.Surface)
                            .border(1.dp, KpColors.Border, RoundedCornerShape(10.dp))
                            .clickable(enabled = enabled, onClick = action),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = key,
                            color = if (enabled) {
                                if (isDigit) KpColors.Text else KpColors.TextSecondary
                            } else {
                                KpColors.TextMuted
                            },
                            fontSize = if (isDigit) 22.sp else 14.sp,
                            fontFamily = if (isDigit) FontFamily.Monospace else FontFamily.Default,
                            fontWeight = if (isDigit) FontWeight.Medium else FontWeight.Normal
                        )
                    }
                }
            }
        }
    }
}

/** Full-screen scrim shown while a background native / Keystore job runs. */
@Composable
fun BusyOverlay(label: String) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xDD0B0E11))
            .clickable(onClick = {}),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            CircularProgressIndicator(color = KpColors.Accent, strokeWidth = 3.dp)
            Spacer(Modifier.height(14.dp))
            Text(
                text = if (label.isBlank()) "处理中…" else label,
                color = KpColors.Text,
                fontSize = 14.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "在后台线程执行，不阻塞界面",
                color = KpColors.TextMuted,
                fontSize = 11.sp
            )
        }
    }
}

@Composable
fun KeyValueRow(label: String, value: String, mono: Boolean = false) {
    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Text(label, color = KpColors.TextMuted, fontSize = 11.sp)
        Spacer(Modifier.height(2.dp))
        if (mono) {
            MonoText(value, fontSize = 13, lineHeight = 19, color = KpColors.Text)
        } else {
            Text(value, color = KpColors.Text, fontSize = 13.sp, lineHeight = 19.sp)
        }
    }
}

@Composable
fun RowSpacer(width: Int = 8) {
    Spacer(Modifier.width(width.dp))
}
