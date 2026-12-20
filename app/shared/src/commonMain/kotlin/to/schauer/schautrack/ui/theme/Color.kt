package to.schauer.schautrack.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import kotlin.math.pow
import kotlin.math.roundToInt

// The redesign's tokens (docs/plans/schautrack-redesign.md, "Design system"),
// mirroring the web's palette one-to-one: docs/design/theme.md at the redesign
// Foundation (9898f8ba), "Hand-off for the Android and iOS apps". Sky primary,
// success / warning / destructive status colours, one colour per macro, a
// purple brand tile. Every dark surface is derived from ONE base with the
// web's white-mix percentages. No `Color(0x…)` outside ui/theme: NoRawColorTest.

val Black = Color(0xFF000000)
val White = Color(0xFFFFFFFF)

/** Default ink for vectors that are always tinted at the call site (LucideIcons, Logo). */
val VectorInk = Black

/**
 * THE dark base: the default the presets and the picker start from. The web's
 * `--dark-base` and `res/values-night/colors.xml` (`bg_1`/`bg_2`) mirror it.
 */
val DarkBase = Color(0xFF1A1A1A)

/** Black, Dark grey (the default), Graphite. Labels: strings_app.xml `theme_base_*`. */
val DarkBasePresets: List<Color> = listOf(Color(0xFF000000), DarkBase, Color(0xFF242424))

/** The lightest base allowed: theme.md guarantees 4.5:1 for every text colour up to #262626. */
const val DARK_BASE_MAX = 0x26

/** Neutralises [c] to a grey (mean of the channels) and clamps it to #000000..#262626. */
fun clampDarkBase(c: Color): Color {
    val argb = c.toArgb()
    val mean = (((argb shr 16) and 0xFF) + ((argb shr 8) and 0xFF) + (argb and 0xFF)) / 3.0
    val v = mean.roundToInt().coerceIn(0, DARK_BASE_MAX)
    return grey(v)
}

/**
 * CSS `color-mix(in srgb, this, [other] [pct]%)`: per-channel linear mix in
 * sRGB, rounded, as the browser resolves the web's dark tokens.
 */
fun Color.mix(other: Color, pct: Int): Color {
    val a = toArgb(); val b = other.toArgb()
    fun ch(shift: Int): Int {
        val x = (a shr shift) and 0xFF; val y = (b shr shift) and 0xFF
        return (x * (100 - pct) + y * pct + 50) / 100
    }
    return Color((0xFF shl 24) or (ch(16) shl 16) or (ch(8) shl 8) or ch(0))
}

private fun grey(v: Int): Color = Color((0xFF shl 24) or (v shl 16) or (v shl 8) or v)

/** `#RRGGBB`, upper case. */
fun Color.toHex(): String = "#" + (toArgb() and 0xFFFFFF).toString(16).uppercase().padStart(6, '0')

/** Parses `#RRGGBB` (or `RRGGBB`); null when malformed. */
fun parseHexColor(s: String?): Color? {
    val h = s?.trim()?.removePrefix("#") ?: return null
    if (h.length != 6 || h.any { it !in "0123456789abcdefABCDEF" }) return null
    return Color(0xFF000000L or h.toLong(16))
}

/** WCAG 2 contrast ratio of two opaque colours. */
fun contrastRatio(a: Color, b: Color): Double {
    fun lum(c: Color): Double {
        fun lin(v: Float): Double = if (v <= 0.03928f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        return 0.2126 * lin(c.red) + 0.7152 * lin(c.green) + 0.0722 * lin(c.blue)
    }
    val (l1, l2) = lum(a) to lum(b)
    return (maxOf(l1, l2) + 0.05) / (minOf(l1, l2) + 0.05)
}

/** One colour per macro (the web's `--macro-*`): a swatch by the name, the letter in entry rows. */
@Immutable
data class MacroColors(val kcal: Color, val protein: Color, val carbs: Color, val fat: Color, val fiber: Color, val sugar: Color) {
    /** By the API's macro key (`calories`/`kcal`, `protein`, …); null for an unknown key. */
    fun of(key: String): Color? = when (key) {
        "calories", "kcal" -> kcal
        "protein" -> protein
        "carbs" -> carbs
        "fat" -> fat
        "fiber" -> fiber
        "sugar" -> sugar
        else -> null
    }
}

/** The shadcn token set the web's CSS variables define, one field per variable, plus the web's four extras. */
@Immutable
data class StColors(
    val background: Color, val foreground: Color, val card: Color, val cardFg: Color,
    val popover: Color, val popoverFg: Color, val primary: Color, val primaryFg: Color,
    val secondary: Color, val secondaryFg: Color, val muted: Color, val mutedFg: Color,
    val accent: Color, val accentFg: Color, val destructive: Color, val destructiveFg: Color,
    /** Destructive text: the destructive colour itself (the web's `text-destructive`, 4.5:1 in both themes). */
    val destructiveText: Color, val border: Color, val input: Color, val ring: Color,
    /** chart-1 … chart-5. */
    val chart: List<Color>, val isDark: Boolean,
    val success: Color, val successFg: Color, val warning: Color, val warningFg: Color,
    /** The logo tile and its mark. */
    val brand: Color, val brandFg: Color,
    val macro: MacroColors,
)

private val Sky400 = Color(0xFF38BDF8)
/** The logo tile and mark: public/logo.svg's purple, the same as the launcher icon, in both themes. */
private val Brand = Color(0xFF7E22CE)
private val BrandFg = Color(0xFFF3E8FF)

fun lightStColors(): StColors {
    val fg = Color(0xFF18181B)
    val destructive = Color(0xFFB91C1C)
    return StColors(
        background = White, foreground = fg, card = White, cardFg = fg, popover = White, popoverFg = fg,
        primary = Color(0xFF0369A1), primaryFg = White, secondary = Color(0xFFF4F4F5), secondaryFg = fg,
        muted = Color(0xFFF4F4F5), mutedFg = Color(0xFF52525B), accent = Color(0xFFE0F2FE), accentFg = Color(0xFF0C4A6E),
        destructive = destructive, destructiveFg = White, destructiveText = destructive,
        border = Color(0xFFE4E4E7), input = Color(0xFFD4D4D8), ring = Color(0xFF0284C7),
        chart = listOf(Color(0xFF0369A1), Color(0xFF9333EA), Color(0xFF15803D), Color(0xFFB45309), Color(0xFFBE185D)),
        isDark = false,
        success = Color(0xFF15803D), successFg = White, warning = Color(0xFFB45309), warningFg = White,
        brand = Brand, brandFg = BrandFg,
        macro = MacroColors(Color(0xFF4F46E5), Color(0xFF0E7490), Color(0xFF7C3AED), Color(0xFFC2410C), Color(0xFF4D7C0F), Color(0xFFBE185D)),
    )
}

/** The dark theme from one base: card +5% white, popover +7, muted/secondary +10, border +14, input +22, accent +20% sky. */
fun darkStColors(base: Color = DarkBase): StColors {
    val b = clampDarkBase(base)
    val fg = Color(0xFFEDEDED)
    val destructive = Color(0xFFF87777)
    return StColors(
        background = b, foreground = fg, card = b.mix(White, 5), cardFg = fg, popover = b.mix(White, 7), popoverFg = fg,
        primary = Sky400, primaryFg = Color(0xFF082F49), secondary = b.mix(White, 10), secondaryFg = fg,
        muted = b.mix(White, 10), mutedFg = Color(0xFFA3A3A3), accent = b.mix(Sky400, 20), accentFg = fg,
        destructive = destructive, destructiveFg = Color(0xFF450A0A), destructiveText = destructive,
        border = b.mix(White, 14), input = b.mix(White, 22), ring = Sky400,
        chart = listOf(Sky400, Color(0xFFC084FC), Color(0xFF4ADE80), Color(0xFFFBBF24), Color(0xFFF472B6)),
        isDark = true,
        success = Color(0xFF4ADE80), successFg = Color(0xFF052E16), warning = Color(0xFFFBBF24), warningFg = Color(0xFF451A03),
        brand = Brand, brandFg = BrandFg,
        macro = MacroColors(Color(0xFF8B95F9), Color(0xFF22D3EE), Color(0xFFA78BFA), Color(0xFFFB923C), Color(0xFFA3E635), Color(0xFFF472B6)),
    )
}

/**
 * Outlines of unselected controls (checkboxes, segmented options): at least 3:1
 * against the card in both themes (WCAG 1.4.11; review r1 P3). `input` (1.5:1
 * on white) stays for field fills and the switch track.
 */
val StColors.controlBorder: Color get() = if (isDark) background.mix(Color.White, 40) else Color(0xFF858590)

/**
 * The logo tile's edge (the web's --brand-border): the fill itself on light;
 * on dark, where the purple is ~2.3:1 on the grey surfaces, a lighter purple
 * (brand + 30% white) that reaches 3:1, so the fill stays the icon's purple.
 */
val StColors.brandBorder: Color get() = if (isDark) brand.mix(White, 30) else brand

/** The switch knob: light keeps the white knob; dark draws "on" bright on the sky track and "off" as a quiet grey. */
fun StColors.switchThumb(checked: Boolean): Color = when {
    !isDark -> background
    checked -> foreground
    else -> mutedFg
}
