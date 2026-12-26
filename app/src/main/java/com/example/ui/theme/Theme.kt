package com.example.ui.theme

import android.app.Activity
import android.os.Build
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat

val LocalIsDarkTheme = staticCompositionLocalOf { false }
val LocalReduceTransparency = staticCompositionLocalOf { false }
val LocalUseDynamicColor = staticCompositionLocalOf { false }
val LocalSupportsRealBlur = staticCompositionLocalOf { Build.VERSION.SDK_INT >= Build.VERSION_CODES.S }

// M3 Expressive motion physics tokens
val ExpressiveSpatialSpringFloat = spring<Float>(
    dampingRatio = 0.72f,
    stiffness = 380f
)

val ExpressiveEffectsSpringColor = spring<Color>(
    dampingRatio = 0.94f,
    stiffness = 480f
)

fun <T> expressiveSpatialSpring() = spring<T>(
    dampingRatio = 0.76f,
    stiffness = Spring.StiffnessMediumLow
)

private val GeminiLightColorScheme = lightColorScheme(
    primary = GeminiLightBlue,
    onPrimary = Color(0xFFFBFCFF),
    primaryContainer = GeminiLightBlueContainer,
    onPrimaryContainer = GeminiLightOnBlueContainer,
    secondary = GeminiLightMint,
    onSecondary = Color(0xFFFBFCFF),
    secondaryContainer = GeminiLightMintContainer,
    onSecondaryContainer = GeminiLightOnMintContainer,
    tertiary = GeminiLightApricot,
    onTertiary = Color(0xFFFBFCFF),
    tertiaryContainer = GeminiLightApricotContainer,
    onTertiaryContainer = GeminiLightOnApricotContainer,
    error = GeminiLightRose,
    onError = Color(0xFFFBFCFF),
    errorContainer = GeminiLightRoseContainer,
    onErrorContainer = GeminiLightOnRoseContainer,
    background = GeminiLightBackground,
    onBackground = GeminiLightOnSurface,
    surface = GeminiLightSurface,
    onSurface = GeminiLightOnSurface,
    surfaceVariant = GeminiLightSurfaceContainer,
    onSurfaceVariant = GeminiLightOnSurfaceVariant,
    surfaceContainerLowest = GeminiLightSurfaceSolid,
    surfaceContainerLow = GeminiLightSurfaceContainerLow,
    surfaceContainer = GeminiLightSurfaceContainer,
    surfaceContainerHigh = GeminiLightSurfaceContainerHigh,
    outline = GeminiLightOutline,
    outlineVariant = GeminiLightOutlineVariant
)

private val GeminiDarkColorScheme = darkColorScheme(
    primary = GeminiDarkBlue,
    onPrimary = GeminiLightOnBlueContainer,
    primaryContainer = GeminiDarkBlueContainer,
    onPrimaryContainer = GeminiDarkOnBlueContainer,
    secondary = GeminiDarkMint,
    onSecondary = GeminiLightOnMintContainer,
    secondaryContainer = GeminiDarkMintContainer,
    onSecondaryContainer = GeminiDarkOnMintContainer,
    tertiary = GeminiDarkApricot,
    onTertiary = GeminiLightOnApricotContainer,
    tertiaryContainer = GeminiDarkApricotContainer,
    onTertiaryContainer = GeminiDarkOnApricotContainer,
    error = GeminiDarkRose,
    onError = GeminiLightOnRoseContainer,
    errorContainer = GeminiDarkRoseContainer,
    onErrorContainer = GeminiDarkOnRoseContainer,
    background = GeminiDarkBackground,
    onBackground = GeminiDarkOnSurface,
    surface = GeminiDarkSurface,
    onSurface = GeminiDarkOnSurface,
    surfaceVariant = GeminiDarkSurfaceContainer,
    onSurfaceVariant = GeminiDarkOnSurfaceVariant,
    surfaceContainerLowest = GeminiDarkSurfaceSolid,
    surfaceContainerLow = GeminiDarkSurfaceContainerLow,
    surfaceContainer = GeminiDarkSurfaceContainer,
    surfaceContainerHigh = GeminiDarkSurfaceContainerHigh,
    outline = GeminiDarkOutline,
    outlineVariant = GeminiDarkOutlineVariant
)

// Disciplined One UI × M3 Expressive shape tokens
val GeminiRoundedShapes = Shapes(
    extraSmall = RoundedCornerShape(12.dp),
    small = RoundedCornerShape(16.dp),
    medium = RoundedCornerShape(24.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(32.dp)
)

@Composable
fun geminiGradientColors(): List<Color> {
    val dynamic = LocalUseDynamicColor.current && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    if (dynamic) {
        val scheme = MaterialTheme.colorScheme
        return listOf(scheme.primary, scheme.primary.copy(alpha = 0.88f), scheme.tertiary)
    }
    return if (LocalIsDarkTheme.current) {
        listOf(GeminiGradStartDark, GeminiGradMidDark, GeminiGradEndDark)
    } else {
        listOf(GeminiGradStartLight, GeminiGradMidLight, GeminiGradEndLight)
    }
}

@Composable
fun geminiGradientBrush(): Brush = Brush.linearGradient(colors = geminiGradientColors())

/**
 * 3-tier Liquid Glass directional rim highlight:
 * Tier 1/2: crisp top-left specular edge softening into bottom rim.
 * Tier 3 (Reduce Transparency): solid hairline outline matching M3 contrast.
 */
@Composable
fun liquidBorderBrush(accent: Color? = null): Brush {
    val isDark = LocalIsDarkTheme.current
    val solid = LocalReduceTransparency.current
    if (accent != null) {
        return Brush.verticalGradient(
            colors = if (solid) {
                listOf(accent.copy(alpha = 0.72f), accent.copy(alpha = 0.55f))
            } else {
                listOf(
                    accent.copy(alpha = if (isDark) 0.62f else 0.48f),
                    accent.copy(alpha = if (isDark) 0.24f else 0.18f)
                )
            }
        )
    }
    if (solid) {
        val outline = MaterialTheme.colorScheme.outlineVariant
        return Brush.verticalGradient(listOf(outline, outline))
    }
    return Brush.verticalGradient(
        colors = if (isDark) {
            listOf(
                Color.White.copy(alpha = 0.20f),
                Color.White.copy(alpha = 0.06f),
                Color.White.copy(alpha = 0.11f)
            )
        } else {
            listOf(
                Color.White.copy(alpha = 0.94f),
                Color(0xFFC5D2E6).copy(alpha = 0.55f),
                Color.White.copy(alpha = 0.76f)
            )
        }
    )
}

/**
 * 3-tier Liquid Glass fill resolver:
 * - Reduce Transparency (Tier 3): solid opaque M3 surface (no translucency bleed).
 * - API 30- (Tier 2): slightly richer translucent tint (fast without blur).
 * - API 31+ (Tier 1): crisp airy glass tint over blurred ambient aura.
 */
@Composable
fun liquidSurfaceColor(strong: Boolean = false): Color {
    val isDark = LocalIsDarkTheme.current
    val reduceTransparency = LocalReduceTransparency.current
    val supportsBlur = LocalSupportsRealBlur.current

    if (reduceTransparency) {
        return if (strong) {
            MaterialTheme.colorScheme.surfaceContainerLow
        } else {
            MaterialTheme.colorScheme.surfaceContainerLowest
        }
    }
    return if (supportsBlur) {
        when {
            isDark && strong -> Color(0xD91A2233)
            isDark -> Color(0xB8171F2E)
            strong -> Color(0xECFBFCFF)
            else -> Color(0xC8FBFCFF)
        }
    } else {
        // Tier 2 fallback: higher opacity tint keeps readability crisp on older devices
        when {
            isDark && strong -> Color(0xEB1A2233)
            isDark -> Color(0xD4171F2E)
            strong -> Color(0xF5FBFCFF)
            else -> Color(0xE0FBFCFF)
        }
    }
}

@Composable
fun TitaniumGuardTheme(
    darkTheme: Boolean = false,
    useDynamicColor: Boolean = false,
    reduceTransparency: Boolean = false,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        useDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> GeminiDarkColorScheme
        else -> GeminiLightColorScheme
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                WindowCompat.getInsetsController(window, view).apply {
                    isAppearanceLightStatusBars = !darkTheme
                    isAppearanceLightNavigationBars = !darkTheme
                }
            }
        }
    }

    CompositionLocalProvider(
        LocalIsDarkTheme provides darkTheme,
        LocalUseDynamicColor provides useDynamicColor,
        LocalReduceTransparency provides reduceTransparency,
        LocalSupportsRealBlur provides (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = TitaniumTypography,
            shapes = GeminiRoundedShapes,
            content = content
        )
    }
}
