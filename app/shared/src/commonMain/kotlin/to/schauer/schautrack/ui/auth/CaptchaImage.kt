package to.schauer.schautrack.ui.auth

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * The server's captcha SVG (service/captcha.go renderCaptchaSVG), as drawing
 * commands. Its shape is fixed by our own server: one background `rect`,
 * noise `line`s and one rotated `text` per character. Parsing it here and
 * drawing it on a Canvas works the same on Android and iOS, where SVG
 * decoders tend to drop `<text>` — and the captcha is nothing but text.
 */
data class CaptchaDrawing(
    val width: Float,
    val height: Float,
    val background: Color?,
    val lines: List<CaptchaLine>,
    val glyphs: List<CaptchaGlyph>,
)

data class CaptchaLine(val x1: Float, val y1: Float, val x2: Float, val y2: Float, val color: Color, val strokeWidth: Float)

/** One character; ([x], [y]) is the baseline centre (text-anchor middle), [rotate] degrees about it. */
data class CaptchaGlyph(val char: String, val x: Float, val y: Float, val fontSize: Float, val color: Color, val rotate: Float)

private val TAG = Regex("""<(svg|rect|line|text)\b([^>]*)>(?:([^<]*)</text>)?""")
private val ATTR = Regex("""([a-zA-Z-]+)="([^"]*)"""")
private val ROTATE = Regex("""rotate\(\s*(-?[\d.]+)""")

private fun hexColor(s: String?): Color? {
    val h = s?.trim()?.removePrefix("#") ?: return null
    if (h.length != 6) return null
    val v = h.toLongOrNull(16) ?: return null
    return Color(0xFF000000 or v) // raw-colour-ok: a colour parsed from the server's SVG
}

/** Parses the captcha SVG; null when it is not one (nothing to draw, so the text question stands alone). */
fun parseCaptchaSvg(svg: String): CaptchaDrawing? {
    var width = 0f
    var height = 0f
    var background: Color? = null
    val lines = mutableListOf<CaptchaLine>()
    val glyphs = mutableListOf<CaptchaGlyph>()
    for (m in TAG.findAll(svg)) {
        val a = ATTR.findAll(m.groupValues[2]).associate { it.groupValues[1] to it.groupValues[2] }
        fun f(name: String) = a[name]?.toFloatOrNull()
        when (m.groupValues[1]) {
            "svg" -> { width = f("width") ?: 0f; height = f("height") ?: 0f }
            "rect" -> if (background == null) background = hexColor(a["fill"])
            "line" -> {
                val color = hexColor(a["stroke"]) ?: continue
                lines += CaptchaLine(f("x1") ?: 0f, f("y1") ?: 0f, f("x2") ?: 0f, f("y2") ?: 0f, color, f("stroke-width") ?: 1f)
            }
            "text" -> {
                val ch = m.groupValues[3]
                if (ch.isBlank()) continue
                glyphs += CaptchaGlyph(
                    ch, f("x") ?: 0f, f("y") ?: 0f, f("font-size") ?: 24f, hexColor(a["fill"]) ?: Color.White, // raw-colour-ok: SVG default fill
                    a["transform"]?.let { ROTATE.find(it)?.groupValues?.get(1)?.toFloatOrNull() } ?: 0f,
                )
            }
        }
    }
    if (width <= 0f || height <= 0f || glyphs.isEmpty()) return null
    return CaptchaDrawing(width, height, background, lines, glyphs)
}

/**
 * The web's `grayscale invert dark:invert-0`: every colour to its luminance,
 * then inverted in light so the dark captcha reads as dark-on-light there.
 */
fun captchaTone(c: Color, invert: Boolean): Color {
    val l = (0.2126f * c.red + 0.7152f * c.green + 0.0722f * c.blue).coerceIn(0f, 1f)
    val v = if (invert) 1f - l else l
    return Color(v, v, v, c.alpha)
}

/** The captcha picture, 150×50 like the web's `<img>`, with [alt] as its accessible name. */
@Composable
fun CaptchaImage(svg: String, alt: String, modifier: Modifier = Modifier) {
    val drawing = remember(svg) { parseCaptchaSvg(svg) } ?: return
    val c = LocalStColors.current
    val invert = !c.isDark
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    val shape = RoundedCornerShape(StRadius.md)
    Canvas(
        modifier.size(drawing.width.dp, drawing.height.dp).clip(shape).border(1.dp, c.border, shape)
            .semantics { contentDescription = alt; role = Role.Image }
            .testTag("captcha-image"),
    ) {
        val k = size.width / drawing.width
        drawing.background?.let { drawRect(captchaTone(it, invert)) }
        for (l in drawing.lines) {
            drawLine(captchaTone(l.color, invert), Offset(l.x1 * k, l.y1 * k), Offset(l.x2 * k, l.y2 * k), l.strokeWidth * k)
        }
        for (g in drawing.glyphs) {
            val style = TextStyle(
                fontFamily = FontFamily.Monospace,
                fontSize = with(density) { (g.fontSize * k).toSp() },
                color = captchaTone(g.color, invert),
            )
            val layout = measurer.measure(g.char, style)
            val pivot = Offset(g.x * k, g.y * k)
            rotate(g.rotate, pivot) {
                drawText(layout, topLeft = Offset(pivot.x - layout.size.width / 2f, pivot.y - layout.firstBaseline))
            }
        }
    }
}
