package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.local.AppLanguage
import com.example.ui.i18n.LocalUiStrings
import com.example.ui.i18n.stringsFor

@Immutable
data class SecurityStatusColors(
    val safe: Color,
    val safeContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val critical: Color,
    val criticalContainer: Color,
    val heroGradientStart: Color,
    val heroGradientEnd: Color,
)

private val LightStatusColors = SecurityStatusColors(
    safe = SafeGreenLight,
    safeContainer = SafeGreenContainerLight,
    warning = WarningAmberLight,
    warningContainer = WarningAmberContainerLight,
    critical = CriticalRedLight,
    criticalContainer = CriticalRedContainerLight,
    heroGradientStart = EmeraldDeep,
    heroGradientEnd = EmeraldPrimary,
)

private val DarkStatusColors = SecurityStatusColors(
    safe = SafeGreenDark,
    safeContainer = SafeGreenContainerDark,
    warning = WarningAmberDark,
    warningContainer = WarningAmberContainerDark,
    critical = CriticalRedDark,
    criticalContainer = CriticalRedContainerDark,
    heroGradientStart = Color(0xFF042D26),
    heroGradientEnd = Color(0xFF0B5247),
)

val LocalSecurityColors = staticCompositionLocalOf { LightStatusColors }

private val SecurityLightColorScheme = lightColorScheme(
    primary = EmeraldPrimary,
    onPrimary = Color.White,
    primaryContainer = SafeGreenContainerLight,
    onPrimaryContainer = EmeraldDeep,
    secondary = EmeraldDeep,
    onSecondary = Color.White,
    secondaryContainer = SurfaceMintHigh,
    onSecondaryContainer = InkSlate,
    tertiary = WarningAmberLight,
    onTertiary = Color.White,
    background = MintBackground,
    onBackground = InkSlate,
    surface = SurfaceWhite,
    onSurface = InkSlate,
    surfaceVariant = SurfaceMintLow,
    onSurfaceVariant = InkMuted,
    outline = OutlineMint,
    outlineVariant = SurfaceMintHigh,
    error = CriticalRedLight,
    onError = Color.White,
    errorContainer = CriticalRedContainerLight,
    onErrorContainer = Color(0xFF6B0E16),
)

private val SecurityDarkColorScheme = darkColorScheme(
    primary = EmeraldGlow,
    onPrimary = Color(0xFF002D26),
    primaryContainer = SafeGreenContainerDark,
    onPrimaryContainer = Color(0xFF9AF5E4),
    secondary = EmeraldBright,
    onSecondary = Color(0xFF002A23),
    secondaryContainer = ObsidianSurfaceHigh,
    onSecondaryContainer = IceInk,
    tertiary = WarningAmberDark,
    onTertiary = Color(0xFF3A2100),
    background = ObsidianBg,
    onBackground = IceInk,
    surface = ObsidianSurface,
    onSurface = IceInk,
    surfaceVariant = ObsidianSurfaceHigh,
    onSurfaceVariant = IceMuted,
    outline = ObsidianOutline,
    outlineVariant = ObsidianSurfaceHighest,
    error = CriticalRedDark,
    onError = Color(0xFF450007),
    errorContainer = CriticalRedContainerDark,
    onErrorContainer = Color(0xFFFFD6D9),
)

private val SecurityShapes = Shapes(
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun SecurityShieldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    appLanguage: AppLanguage = AppLanguage.AR,
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) SecurityDarkColorScheme else SecurityLightColorScheme
    val statusColors = if (darkTheme) DarkStatusColors else LightStatusColors
    val direction = if (appLanguage == AppLanguage.AR) LayoutDirection.Rtl else LayoutDirection.Ltr
    val strings = stringsFor(appLanguage)

    CompositionLocalProvider(
        LocalLayoutDirection provides direction,
        LocalSecurityColors provides statusColors,
        LocalUiStrings provides strings,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = SecurityTypography,
            shapes = SecurityShapes,
            content = content,
        )
    }
}

object SecurityThemeExtras {
    val statusColors: SecurityStatusColors
        @Composable get() = LocalSecurityColors.current
}
