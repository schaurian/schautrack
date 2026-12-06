package to.schauer.schautrack.ui.theme

import androidx.compose.ui.graphics.Color

// Strictly monochrome palette. Light: black on white; dark: white on dark grey.
// Neutral grays only for surfaces, borders and secondary text. Red is the one
// exception, reserved for errors and destructive actions. No brand/accent hue
// and no Material dynamic colour: change the app's look here and in Theme.kt.

val Black = Color(0xFF000000)
val White = Color(0xFFFFFFFF)

// Light theme grays
val LightSurfaceAlt = Color(0xFFF4F4F4) // cards, sheets
val LightSurfaceHigh = Color(0xFFEAEAEA) // pressed/selected surfaces, track of bars
val LightBorder = Color(0xFFD0D0D0)
val LightSecondaryText = Color(0xFF5E5E5E)

/**
 * THE dark-mode colour. Every dark background, surface, container and border
 * is derived from it in [DarkPalette] by stepping each channel lighter, so to
 * make dark mode darker or lighter change only this value (e.g. 0xFF121212
 * for near-black, 0xFF242424 for a softer grey) and everything re-themes.
 * Keep it a neutral grey (equal R, G, B). The launch window behind the first
 * frame uses res/values-night/colors.xml `bg_1`/`bg_2`; mirror it there.
 */
val DarkBase = Color(0xFF1A1A1A)

/** The dark palette, derived from one [base]. Steps are 0–255 channel offsets. */
class DarkPalette(val base: Color) {
    val surface = base.lighter(5) // #1F1F1F with the default base
    val container = base.lighter(12) // #262626: cards, sheets, fields
    val containerHigh = base.lighter(20) // #2E2E2E: selected/pressed, bar tracks
    val containerHighest = base.lighter(28) // #363636
    val border = base.lighter(32) // #3A3A3A
    val outline = base.lighter(112) // #8A8A8A: field outlines, dividers that must read
}

/** Adds [step] (0–255) to each RGB channel, clamped at white. */
fun Color.lighter(step: Int): Color {
    val d = step / 255f
    return Color(red = (red + d).coerceAtMost(1f), green = (green + d).coerceAtMost(1f), blue = (blue + d).coerceAtMost(1f), alpha = alpha)
}

val DarkSecondaryText = Color(0xFFA3A3A3)

// Errors and destructive actions only.
val ErrorRedLight = Color(0xFFC62828)
val ErrorRedDark = Color(0xFFFF6B6B)

/**
 * Macro series are told apart by gray shade, never by hue. Order: protein,
 * carbs, fat, fiber, sugar. Each list runs from strongest to weakest contrast
 * against its background.
 */
val MacroShadesLight = listOf(
    Color(0xFF000000),
    Color(0xFF404040),
    Color(0xFF707070),
    Color(0xFF9A9A9A),
    Color(0xFFBDBDBD),
)
val MacroShadesDark = listOf(
    Color(0xFFFFFFFF),
    Color(0xFFC8C8C8),
    Color(0xFF969696),
    Color(0xFF6E6E6E),
    Color(0xFF4E4E4E),
)
