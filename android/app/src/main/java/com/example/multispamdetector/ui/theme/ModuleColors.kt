package com.example.multispamdetector.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

internal data class ModuleColors(
    val accent: Color,
    val onAccent: Color,
    val container: Color,
    val onContainer: Color
)

@Composable
internal fun moduleColors(route: String): ModuleColors? {
    val dark = isSystemInDarkTheme()
    return when (route) {
        "SMS" -> if (dark) ModuleColors(Color(0xFFA9C7FF), Color(0xFF062F62), Color(0xFF183962), Color(0xFFD8E7FF))
            else ModuleColors(Color(0xFF20599C), Color.White, Color(0xFFE0EDFF), Color(0xFF142F57))
        "GMAIL" -> if (dark) ModuleColors(Color(0xFFE0BCFF), Color(0xFF41205E), Color(0xFF482B60), Color(0xFFF1DEFF))
            else ModuleColors(Color(0xFF75459B), Color.White, Color(0xFFF0E3FA), Color(0xFF48245F))
        "WEBSITE" -> if (dark) ModuleColors(Color(0xFF87D8D0), Color(0xFF003734), Color(0xFF174742), Color(0xFFC9F4EF))
            else ModuleColors(Color(0xFF006A65), Color.White, Color(0xFFD8F2EE), Color(0xFF123F3B))
        "PAYMENT" -> if (dark) ModuleColors(Color(0xFFFFCA8A), Color(0xFF472800), Color(0xFF503612), Color(0xFFFFE4C2))
            else ModuleColors(Color(0xFF805015), Color.White, Color(0xFFFFEAD0), Color(0xFF4C3110))
        else -> null
    }
}