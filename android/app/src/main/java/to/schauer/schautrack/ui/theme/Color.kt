package to.schauer.schautrack.ui.theme

import androidx.compose.ui.graphics.Color

// Strictly monochrome palette. Light: black on white; dark: white on black.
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

// Dark theme grays
val DarkSurfaceAlt = Color(0xFF111111)
val DarkSurfaceHigh = Color(0xFF222222)
val DarkBorder = Color(0xFF3A3A3A)
val DarkSecondaryText = Color(0xFFA8A8A8)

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
