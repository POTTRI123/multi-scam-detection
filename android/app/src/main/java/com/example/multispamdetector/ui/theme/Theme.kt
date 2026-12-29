package com.example.multispamdetector.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightScheme = lightColorScheme(
    primary = Color(0xFF47349A),
    primaryContainer = Color(0xFFEDE6FF),
    onPrimaryContainer = Color(0xFF281955),
    secondary = Color(0xFF006756),
    secondaryContainer = Color(0xFFC9F1E4),
    onSecondaryContainer = Color(0xFF004033),
    tertiary = Color(0xFF8A3F25),
    tertiaryContainer = Color(0xFFFFDDCD),
    onTertiaryContainer = Color(0xFF562313),
    background = Color(0xFFF9F7FE),
    surface = Color(0xFFFFFBFF),
    onSurface = Color(0xFF1B1830),
    surfaceVariant = Color(0xFFEDE8F6),
    onSurfaceVariant = Color(0xFF49445A),
    outline = Color(0xFF776E87)
)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFFCEBEFF),
    onPrimary = Color(0xFF2C1A69),
    primaryContainer = Color(0xFF463486),
    onPrimaryContainer = Color(0xFFF0E6FF),
    secondary = Color(0xFF85DAC5),
    onSecondary = Color(0xFF00382E),
    secondaryContainer = Color(0xFF135047),
    onSecondaryContainer = Color(0xFFB7F1E4),
    tertiary = Color(0xFFFFB59E),
    onTertiary = Color(0xFF572211),
    tertiaryContainer = Color(0xFF723B29),
    onTertiaryContainer = Color(0xFFFFDBCE),
    background = Color(0xFF141225),
    surface = Color(0xFF1B182D),
    onSurface = Color(0xFFF1EBFF),
    surfaceVariant = Color(0xFF302B43),
    onSurfaceVariant = Color(0xFFD9D0EA),
    outline = Color(0xFF9D94B1)
)

@Composable
fun MultispamdetectorTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkScheme else LightScheme,
        typography = Typography,
        content = content
    )
}

