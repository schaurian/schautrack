package to.schauer.schautrack.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** The theme choice, per device (SharedPreferences `schautrack.theme`: light|dark|system). */
enum class ThemePref {
    Light, Dark, System;

    /** The stored value: `light`, `dark` or `system`. */
    val key: String get() = name.lowercase()

    companion object {
        /** Parses the stored value; anything unknown is [System], the default. */
        fun parse(s: String?): ThemePref = entries.firstOrNull { it.key == s } ?: System
    }
}

/** The redesign's radius scale (`--radius` 10px: sm 6, md 8, lg 10, xl 14), plus the FAB. */
object StRadius {
    val sm = 6.dp
    val md = 8.dp
    val lg = 10.dp
    val xl = 14.dp
    val fab = 16.dp
}

/** Touch-target sizes: controls 44dp (web h-11), lg 48, bottom-nav items and the FAB 56. */
object StSize {
    val control = 44.dp
    val controlLg = 48.dp
    val navItem = 56.dp
    val fab = 56.dp
}

/** The active token set. Components read colours from here or from MaterialTheme.colorScheme. */
val LocalStColors: ProvidableCompositionLocal<StColors> = staticCompositionLocalOf { lightStColors() }

/** Resolves the theme choice; [System] follows the device. */
@Composable
fun ThemePref.isDark(): Boolean = when (this) {
    ThemePref.Light -> false
    ThemePref.Dark -> true
    ThemePref.System -> isSystemInDarkTheme()
}

/**
 * Maps the shadcn tokens onto Material 3 roles, so a stock M3 component lands on
 * the same colours. Several roles share a value on purpose; `contentColorFor`
 * walks the roles in a fixed order (primary, secondary, tertiary, background,
 * error, the containers, inverseSurface, surface, …) and must never resolve a
 * card, sheet or field to red or to secondary grey text: DarkThemeTest holds that.
 * `secondaryContainer` is `muted` so a muted surface resolves to `foreground`
 * before `surfaceVariant` (whose content colour is muted-foreground) is reached.
 */
fun StColors.toColorScheme(): ColorScheme = if (isDark) {
    darkColorScheme(
        primary = primary, onPrimary = primaryFg,
        primaryContainer = accent, onPrimaryContainer = foreground, inversePrimary = background,
        secondary = primary, onSecondary = primaryFg,
        secondaryContainer = muted, onSecondaryContainer = foreground,
        tertiary = primary, onTertiary = primaryFg,
        tertiaryContainer = accent, onTertiaryContainer = foreground,
        background = background, onBackground = foreground,
        surface = background, onSurface = foreground,
        surfaceVariant = muted, onSurfaceVariant = mutedFg,
        surfaceTint = Color.Transparent,
        inverseSurface = foreground, inverseOnSurface = background,
        error = destructive, onError = destructiveFg,
        errorContainer = background, onErrorContainer = destructiveText,
        outline = input, outlineVariant = border,
        scrim = Black,
        surfaceBright = popover, surfaceDim = background,
        surfaceContainerLowest = background, surfaceContainerLow = card, surfaceContainer = card,
        surfaceContainerHigh = popover, surfaceContainerHighest = muted,
    )
} else {
    lightColorScheme(
        primary = primary, onPrimary = primaryFg,
        primaryContainer = accent, onPrimaryContainer = foreground, inversePrimary = background,
        secondary = primary, onSecondary = primaryFg,
        secondaryContainer = muted, onSecondaryContainer = foreground,
        tertiary = primary, onTertiary = primaryFg,
        tertiaryContainer = accent, onTertiaryContainer = foreground,
        background = background, onBackground = foreground,
        surface = background, onSurface = foreground,
        surfaceVariant = muted, onSurfaceVariant = mutedFg,
        surfaceTint = Color.Transparent,
        inverseSurface = foreground, inverseOnSurface = background,
        error = destructive, onError = destructiveFg,
        errorContainer = background, onErrorContainer = destructiveText,
        outline = input, outlineVariant = border,
        scrim = Black,
        surfaceBright = popover, surfaceDim = background,
        surfaceContainerLowest = background, surfaceContainerLow = card, surfaceContainer = card,
        surfaceContainerHigh = popover, surfaceContainerHighest = muted,
    )
}

val StShapes = Shapes(
    extraSmall = RoundedCornerShape(StRadius.sm),
    small = RoundedCornerShape(StRadius.md),
    medium = RoundedCornerShape(StRadius.lg),
    large = RoundedCornerShape(StRadius.xl),
    extraLarge = RoundedCornerShape(StRadius.xl),
)

/**
 * The app theme. [pref] is the per-device choice, [darkBase] the dark background
 * (clamped and neutralised; see [darkStColors]). No dynamic colour, by design.
 */
@Composable
fun SchautrackTheme(
    pref: ThemePref = ThemePref.System,
    darkBase: Color = DarkBase,
    content: @Composable () -> Unit,
) {
    val dark = pref.isDark()
    val colors = remember(dark, darkBase) { if (dark) darkStColors(darkBase) else lightStColors() }
    val scheme = remember(colors) { colors.toColorScheme() }
    CompositionLocalProvider(LocalStColors provides colors) {
        MaterialTheme(colorScheme = scheme, typography = stTypography(), shapes = StShapes, content = content)
    }
}
