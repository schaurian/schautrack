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

/** Dark: #FFFFFF on #000000, primary buttons inverted (white fill, black text). */
val DarkColors: ColorScheme = darkColorScheme(
    primary = White,
    onPrimary = Black,
    primaryContainer = DarkSurfaceHigh,
    onPrimaryContainer = White,
    inversePrimary = Black,
    secondary = White,
    onSecondary = Black,
    secondaryContainer = DarkSurfaceHigh,
    onSecondaryContainer = White,
    tertiary = White,
    onTertiary = Black,
    tertiaryContainer = DarkSurfaceHigh,
    onTertiaryContainer = White,
    background = Black,
    onBackground = White,
    surface = Black,
    onSurface = White,
    surfaceVariant = DarkSurfaceAlt,
    onSurfaceVariant = DarkSecondaryText,
    surfaceTint = Color.Transparent,
    inverseSurface = White,
    inverseOnSurface = Black,
    error = ErrorRedDark,
    onError = Black,
    errorContainer = Black,
    onErrorContainer = ErrorRedDark,
    outline = DarkBorder,
    outlineVariant = DarkBorder,
    scrim = Black,
    surfaceBright = DarkSurfaceHigh,
    surfaceDim = Black,
    surfaceContainerLowest = Black,
    surfaceContainerLow = DarkSurfaceAlt,
    surfaceContainer = DarkSurfaceAlt,
    surfaceContainerHigh = DarkSurfaceAlt,
    surfaceContainerHighest = DarkSurfaceHigh,
)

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
