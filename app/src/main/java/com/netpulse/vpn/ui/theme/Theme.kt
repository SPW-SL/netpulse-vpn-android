package com.netpulse.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BgMain = Color(0xFF0B0F19)
val BgCard = Color(0xFF131B2E)
val BgInput = Color(0xFF0D1322)
val BorderSubtle = Color(0xFF22304D)
val AccentCyan = Color(0xFF06B6D4)
val AccentSky = Color(0xFF38BDF8)
val AccentGreen = Color(0xFF10B981)
val AccentAmber = Color(0xFFF59E0B)
val AccentRed = Color(0xFFEF4444)
val TextPrimary = Color(0xFFF8FAFC)
val TextSecondary = Color(0xFF94A3B8)
val TextMuted = Color(0xFF64748B)

private val NetPulseDarkColors = darkColorScheme(
    primary = AccentCyan,
    onPrimary = Color(0xFF04131D),
    secondary = AccentSky,
    onSecondary = Color(0xFF04131D),
    tertiary = AccentGreen,
    background = BgMain,
    onBackground = TextPrimary,
    surface = BgCard,
    onSurface = TextPrimary,
    surfaceVariant = BgInput,
    onSurfaceVariant = TextSecondary,
    outline = BorderSubtle,
    error = AccentRed
)

@Composable
fun NetPulseTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NetPulseDarkColors,
        content = content
    )
}
