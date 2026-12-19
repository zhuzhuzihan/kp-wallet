package com.kpwallet.signer.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Graphite Vault tokens (signer/docs/signer-ui.md section 10.2). */
object KpColors {
    val Bg = Color(0xFF0B0E11)
    val Surface = Color(0xFF111518)
    val Surface2 = Color(0xFF171C20)
    val Border = Color(0xFF263038)
    val BorderStrong = Color(0xFF38454F)
    val Text = Color(0xFFE8EEF2)
    val TextSecondary = Color(0xFF9AA8B3)
    val TextMuted = Color(0xFF6F7D88)
    val Accent = Color(0xFF5B9CFF)
    val AccentStrong = Color(0xFF3B82F6)
    val OnAccent = Color(0xFF04101F)
    val Success = Color(0xFF2FBF71)
    val Warning = Color(0xFFF0A020)
    val Danger = Color(0xFFF04438)
    val Info = Color(0xFF6EA8FE)
}

private val KpDarkScheme = darkColorScheme(
    primary = KpColors.Accent,
    onPrimary = KpColors.OnAccent,
    primaryContainer = KpColors.Surface2,
    onPrimaryContainer = KpColors.Text,
    secondary = KpColors.Info,
    onSecondary = KpColors.OnAccent,
    secondaryContainer = KpColors.Surface2,
    onSecondaryContainer = KpColors.Text,
    tertiary = KpColors.Success,
    onTertiary = KpColors.OnAccent,
    background = KpColors.Bg,
    onBackground = KpColors.Text,
    surface = KpColors.Surface,
    onSurface = KpColors.Text,
    surfaceVariant = KpColors.Surface2,
    onSurfaceVariant = KpColors.TextSecondary,
    outline = KpColors.Border,
    outlineVariant = KpColors.Border,
    error = KpColors.Danger,
    onError = Color.White,
    errorContainer = KpColors.Surface2,
    onErrorContainer = KpColors.Danger,
    scrim = Color(0xCC000000)
)

private val KpTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = 0.sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 19.sp,
        lineHeight = 25.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 19.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 17.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Default,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp
    )
)

private val KpShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(10.dp),
    large = RoundedCornerShape(12.dp),
    extraLarge = RoundedCornerShape(16.dp)
)

@Composable
fun VaultTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = KpDarkScheme,
        typography = KpTypography,
        shapes = KpShapes,
        content = content
    )
}
