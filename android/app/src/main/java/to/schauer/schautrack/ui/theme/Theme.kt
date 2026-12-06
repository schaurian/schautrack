package to.schauer.schautrack.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/**
 * Light: #000000 on #FFFFFF. Primary buttons are filled black with white text.
 * Every role Material 3 might colour (primary, secondary, tertiary and their
 * containers) is mapped to black, white or a neutral gray, so no component
 * falls back to a baseline purple.
 */
val LightColors: ColorScheme = lightColorScheme(
    primary = Black,
    onPrimary = White,
    primaryContainer = LightSurfaceHigh,
    onPrimaryContainer = Black,
    inversePrimary = White,
    secondary = Black,
    onSecondary = White,
    secondaryContainer = LightSurfaceHigh,
    onSecondaryContainer = Black,
    tertiary = Black,
    onTertiary = White,
    tertiaryContainer = LightSurfaceHigh,
    onTertiaryContainer = Black,
    background = White,
    onBackground = Black,
    surface = White,
    onSurface = Black,
    surfaceVariant = LightSurfaceAlt,
    onSurfaceVariant = LightSecondaryText,
    surfaceTint = Color.Transparent,
    inverseSurface = Black,
    inverseOnSurface = White,
    error = ErrorRedLight,
    onError = White,
    errorContainer = White,
    onErrorContainer = ErrorRedLight,
    outline = LightBorder,
    outlineVariant = LightBorder,
    scrim = Black,
    surfaceBright = White,
    surfaceDim = LightSurfaceHigh,
    surfaceContainerLowest = White,
    surfaceContainerLow = LightSurfaceAlt,
    surfaceContainer = LightSurfaceAlt,
    surfaceContainerHigh = LightSurfaceAlt,
    surfaceContainerHighest = LightSurfaceHigh,
)

/**
 * Dark: white on dark grey, primary buttons inverted (white fill, dark-grey
 * text). Every colour comes from [base]; see [DarkBase] to change it. Nothing
 * here is pure black: [DarkThemeTest] holds that.
 */
fun darkColors(base: Color = DarkBase): ColorScheme {
    val p = DarkPalette(base)
    return darkColorScheme(
        primary = White,
        onPrimary = base,
        primaryContainer = p.containerHigh,
        onPrimaryContainer = White,
        inversePrimary = base,
        secondary = White,
        onSecondary = base,
        secondaryContainer = p.containerHigh,
        onSecondaryContainer = White,
        tertiary = White,
        onTertiary = base,
        tertiaryContainer = p.containerHigh,
        onTertiaryContainer = White,
        background = base,
        onBackground = White,
        surface = p.surface,
        onSurface = White,
        // Not equal to surfaceContainer, or the entry sheet's text turns secondary grey.
        surfaceVariant = p.containerHighest,
        onSurfaceVariant = DarkSecondaryText,
        surfaceTint = Color.Transparent,
        inverseSurface = White,
        inverseOnSurface = base,
        error = ErrorRedDark,
        onError = base,
        // Must not equal surface: contentColorFor() checks errorContainer before
        // surface, so cards would get red text. Equal to background is safe
        // (background is checked first).
        errorContainer = base,
        onErrorContainer = ErrorRedDark,
        outline = p.outline,
        outlineVariant = p.border,
        scrim = base,
        surfaceBright = p.containerHigh,
        surfaceDim = base,
        surfaceContainerLowest = base,
        surfaceContainerLow = p.surface,
        surfaceContainer = p.container,
        surfaceContainerHigh = p.containerHigh,
        surfaceContainerHighest = p.containerHighest,
    )
}

val DarkColors: ColorScheme = darkColors()

/** Gray shades for macro series (protein, carbs, fat, fiber, sugar). */
val LocalMacroShades = staticCompositionLocalOf { MacroShadesLight }

/** Follows the system light/dark setting. No dynamic colour, by design. */
@Composable
fun SchautrackTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(LocalMacroShades provides if (darkTheme) MacroShadesDark else MacroShadesLight) {
        MaterialTheme(
            colorScheme = if (darkTheme) DarkColors else LightColors,
            content = content,
        )
    }
}
