package to.schauer.schautrack.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import java.util.Locale
import kotlin.math.pow
import kotlin.math.roundToInt

// The redesign's tokens (docs/plans/schautrack-redesign.md, "Design system"),
// one-to-one with the web's CSS variables, plus the dark ramp shared with the
// web (docs/plans/schautrack-app-parity.md, Decided question 3): every dark
// colour is derived from ONE base. Strictly monochrome; red is `destructive`
// only. No `Color(0x…)` outside ui/theme: NoRawColorTest holds that.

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

/** The lightest base allowed: anything lighter loses the contrast steps above it. */
const val DARK_BASE_MAX = 0x2A

/** Neutralises [c] to a grey (mean of the channels) and clamps it to #000000..#2A2A2A. */
fun clampDarkBase(c: Color): Color {
    val argb = c.toArgb()
    val mean = (((argb shr 16) and 0xFF) + ((argb shr 8) and 0xFF) + (argb and 0xFF)) / 3.0
    val v = mean.roundToInt().coerceIn(0, DARK_BASE_MAX)
    return grey(v)
}

/** Adds [step] (0–255) to each RGB channel, clamped at white. Integer maths, so steps are exact. */
fun Color.lighter(step: Int): Color {
    val argb = toArgb()
    fun ch(shift: Int) = (((argb shr shift) and 0xFF) + step).coerceIn(0, 255)
    return Color((0xFF shl 24) or (ch(16) shl 16) or (ch(8) shl 8) or ch(0))
}

private fun grey(v: Int): Color = Color((0xFF shl 24) or (v shl 16) or (v shl 8) or v)

/** `#RRGGBB`, upper case. */
fun Color.toHex(): String = String.format(Locale.ROOT, "#%06X", toArgb() and 0xFFFFFF)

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

/** The shadcn token set the web's CSS variables define, one field per variable. */
@Immutable
data class StColors(
    val background: Color, val foreground: Color, val card: Color, val cardFg: Color,
    val popover: Color, val popoverFg: Color, val primary: Color, val primaryFg: Color,
    val secondary: Color, val secondaryFg: Color, val muted: Color, val mutedFg: Color,
    val accent: Color, val accentFg: Color, val destructive: Color, val destructiveFg: Color,
    /** Destructive text: red in light; `foreground` in dark, where a destructive border carries the cue. */
    val destructiveText: Color, val border: Color, val input: Color, val ring: Color,
    /** chart-1 … chart-5. */
    val chart: List<Color>, val isDark: Boolean,
)

private val Destructive = Color(0xFFDC2626)

fun lightStColors(): StColors = StColors(
    background = White, foreground = Black, card = White, cardFg = Black, popover = White, popoverFg = Black,
    primary = Black, primaryFg = White, secondary = Color(0xFFF5F5F5), secondaryFg = Black,
    muted = Color(0xFFF5F5F5), mutedFg = Color(0xFF737373), accent = Color(0xFFF5F5F5), accentFg = Black,
    destructive = Destructive, destructiveFg = White, destructiveText = Destructive,
    border = Color(0xFFE5E5E5), input = Color(0xFFD4D4D4), ring = Black,
    chart = listOf(Black, Color(0xFF525252), Color(0xFFA3A3A3), Color(0xFFD4D4D4), Color(0xFF737373)),
    isDark = false,
)

/** The dark ramp: card B+7, popover B+10, muted/secondary/accent B+16, border B+25, input B+45. */
fun darkStColors(base: Color = DarkBase): StColors {
    val b = clampDarkBase(base)
    return StColors(
        background = b, foreground = White, card = b.lighter(7), cardFg = White, popover = b.lighter(10), popoverFg = White,
        primary = White, primaryFg = b, secondary = b.lighter(16), secondaryFg = White,
        muted = b.lighter(16), mutedFg = Color(0xFFA3A3A3), accent = b.lighter(16), accentFg = White,
        destructive = Destructive, destructiveFg = White, destructiveText = White,
        border = b.lighter(25), input = b.lighter(45), ring = White,
        chart = listOf(White, Color(0xFFD4D4D4), Color(0xFF8A8A8A), Color(0xFF525252), Color(0xFFA3A3A3)),
        isDark = true,
    )
}
