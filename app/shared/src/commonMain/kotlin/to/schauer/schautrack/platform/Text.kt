package to.schauer.schautrack.platform

/** `BigDecimal(n).round(MathContext(12)).toDouble()`: floating noise off a chart tick. */
expect fun roundSignificant12(n: Double): Double

/** `BigDecimal.valueOf(v).stripTrailingZeros().toPlainString()`. */
expect fun plainDecimalString(v: Double): String

/**
 * A Double's shortest repr (`v.toString()`, maybe in E notation) as a plain
 * decimal without trailing zeros: what BigDecimal.valueOf(v).stripTrailingZeros()
 * .toPlainString() gives. The iOS [plainDecimalString]; pinned against BigDecimal on the JVM.
 */
fun plainFromRepr(repr: String): String {
    val neg = repr.startsWith("-")
    val body = repr.removePrefix("-")
    val mant = body.substringBefore('E').substringBefore('e')
    val exp = body.substringAfter('E', body.substringAfter('e', "0")).toInt()
    val intPart = mant.substringBefore('.')
    var digits = intPart + mant.substringAfter('.', "")
    var point = intPart.length + exp
    while (digits.startsWith('0')) {
        digits = digits.substring(1)
        point--
    }
    digits = digits.trimEnd('0')
    if (digits.isEmpty()) return "0"
    val out = when {
        point <= 0 -> "0." + "0".repeat(-point) + digits
        point >= digits.length -> digits + "0".repeat(point - digits.length)
        else -> digits.substring(0, point) + "." + digits.substring(point)
    }
    return if (neg) "-$out" else out
}

/**
 * Whether typed amounts take a decimal comma: the app language's rule (formatLanguage), the
 * one numbers are shown in, as the web parses by its i18n language. The device region used
 * to decide, so an English app on a German-region phone read "1,500" kcal as 1.5.
 */
expect fun inputUsesDecimalComma(): Boolean

/** One fraction digit, the device locale, no grouping (the web's formatDecimal). */
expect fun formatOneDecimal(v: Double): String

/** Java's `URLEncoder.encode(s, "UTF-8")`: `a-zA-Z0-9.-*_` kept, space as `+`, the rest as upper-case %XX of the UTF-8 bytes. */
fun formUrlEncode(s: String): String = buildString {
    for (b in s.encodeToByteArray()) {
        val c = b.toInt() and 0xFF
        when {
            c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code ||
                c == '.'.code || c == '-'.code || c == '*'.code || c == '_'.code -> append(c.toChar())
            c == ' '.code -> append('+')
            else -> append('%').append(HEX[c shr 4]).append(HEX[c and 0xF])
        }
    }
}

private const val HEX = "0123456789ABCDEF"

/** Character.isLetterOrDigit / isWhitespace for a code point. */
expect fun isLetterOrDigitCodePoint(cp: Int): Boolean
expect fun isWhitespaceCodePoint(cp: Int): Boolean

/** The string's Unicode code points (String.codePoints()). */
fun String.codePointList(): IntArray {
    val out = ArrayList<Int>(length)
    var i = 0
    while (i < length) {
        val c = this[i]
        if (c.isHighSurrogate() && i + 1 < length && this[i + 1].isLowSurrogate()) {
            out += ((c.code - 0xD800) shl 10) + (this[i + 1].code - 0xDC00) + 0x10000
            i += 2
        } else {
            out += c.code
            i++
        }
    }
    return out.toIntArray()
}

/** A QR code's modules, row-major, true = dark. */
class QrMatrix(val width: Int, val height: Int, private val bits: BooleanArray) {
    fun get(x: Int, y: Int): Boolean = bits[y * width + x]
}

/** [content] as a QR code with no margin (ZXing on Android). */
expect fun qrMatrix(content: String): QrMatrix?

/** Up to one fraction digit, the device locale, no grouping (the plan chart's axis). */
expect fun formatMaxOneDecimal(v: Double): String

/** A whole number with the device locale's grouping (3,157 / 3.157), as the web's formatNumber. */
expect fun formatGroupedInt(v: Int): String

/** A warning in the platform log (Logcat / NSLog). */
expect fun logWarning(tag: String, message: String)

/** A full-screen dialog that draws behind the system bars (the welcome tour). */
expect fun fullScreenDialogProperties(): androidx.compose.ui.window.DialogProperties
