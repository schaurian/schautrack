package to.schauer.schautrack.ui.addfood

import java.text.DecimalFormatSymbols
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToLong

/**
 * The amount expressions the web's entry form accepts (`client/src/lib/mathParser.ts`
 * + `entryValidation.ts`): `+ - * /`, parentheses, `x`/`×` for times, `÷` for
 * divide, a decimal point, and a decimal comma. A small recursive-descent
 * parser with no `eval`; nesting is capped at [MAX_DEPTH] so a hostile paste
 * cannot overflow the stack.
 *
 * Commas: in a decimal-comma language every comma is the decimal point, as on
 * the web. Elsewhere a well-formed thousands group ("1,000") is a separator and
 * any other single comma between digits ("1,5") is a decimal comma (the plan's
 * rule, so a German keyboard works on an English phone). In a decimal-comma
 * language "1.200" is ambiguous and refused with both readings, as on the web.
 */
object AmountExpression {
    const val MAX_DEPTH = 32
    const val MAX_LENGTH = 120

    sealed interface Parsed {
        /** The evaluated value, unrounded (the caller scales by quantity, then rounds). */
        data class Ok(val value: Double) : Parsed
        data object Invalid : Parsed

        /** "1.200" in a decimal-comma language: [whole] = "1200", [decimal] = "1,200". */
        data class Ambiguous(val whole: String, val decimal: String) : Parsed
    }

    private val NUMBER_RE = Regex("^(?:\\d+(?:\\.\\d*)?|\\.\\d+)$")
    private val NUMBER_RUN_RE = Regex("[0-9.,]+")
    private val GROUPED_RE = Regex("^[0-9]{1,3}(,[0-9]{3})+(\\.[0-9]*)?$")
    private val DECIMAL_COMMA_RE = Regex("^[0-9]*,[0-9]+$")
    private val THOUSANDS_DOT_RE = Regex("^[1-9][0-9]{0,2}(\\.[0-9]{3})+$")
    private val HEX_RE = Regex("(^|[^0-9.])0[xX][0-9a-fA-F]")
    private val ALLOWED_RE = Regex("^[0-9+\\-*/().]+$")

    /** Whether the device language writes decimals with a comma. */
    fun localeUsesDecimalComma(locale: Locale = Locale.getDefault()): Boolean =
        DecimalFormatSymbols.getInstance(locale).decimalSeparator == ','

    /** Rounds a half away from zero, like Go's `math.Round` (the server) and the web's preview. */
    fun roundHalfAwayFromZero(v: Double): Long = if (v < 0) -abs(v).roundToLong() else v.roundToLong()

    /** Parses and rounds [input]; null when it is not a valid expression or leaves the int32 range. */
    fun evaluateRounded(input: String, decimalComma: Boolean = false): Int? {
        val p = parse(input, decimalComma) as? Parsed.Ok ?: return null
        val r = roundHalfAwayFromZero(p.value)
        return if (r > Int.MAX_VALUE || r < Int.MIN_VALUE) null else r.toInt()
    }

    fun parse(input: String, decimalComma: Boolean = false): Parsed {
        val compact = input.filterNot { it.isWhitespace() || it == '\u0085' }
        if (compact.isEmpty()) return Parsed.Invalid
        if (decimalComma) {
            NUMBER_RUN_RE.findAll(compact).map { it.value }.firstOrNull { THOUSANDS_DOT_RE.matches(it) }?.let {
                return Parsed.Ambiguous(whole = it.replace(".", ""), decimal = it.replace('.', ','))
            }
        }
        if (HEX_RE.containsMatchIn(input.replace(",", ""))) return Parsed.Invalid
        val commaFixed = if (decimalComma) {
            compact.replace(',', '.')
        } else {
            val sb = StringBuilder()
            var last = 0
            for (m in NUMBER_RUN_RE.findAll(compact)) {
                sb.append(compact, last, m.range.first)
                val run = m.value
                sb.append(
                    when {
                        ',' !in run -> run
                        GROUPED_RE.matches(run) -> run.replace(",", "")
                        DECIMAL_COMMA_RE.matches(run) -> run.replace(',', '.')
                        else -> return Parsed.Invalid
                    },
                )
                last = m.range.last + 1
            }
            sb.append(compact, last, compact.length).toString()
        }
        val expr = commaFixed
            .replace(Regex("[–—−]"), "-")
            .replace(Regex("[xX×]"), "*")
            .replace('÷', '/')
        if (expr.length > MAX_LENGTH || !ALLOWED_RE.matches(expr)) return Parsed.Invalid
        return try {
            val v = Parser(expr).run()
            if (v.isFinite()) Parsed.Ok(v) else Parsed.Invalid
        } catch (_: ParseError) {
            Parsed.Invalid
        }
    }

    private class ParseError : Exception()

    private class Parser(private val s: String) {
        private var pos = 0
        private var depth = 0

        fun run(): Double {
            val v = expression()
            if (pos < s.length) throw ParseError()
            return v
        }

        private fun peek(): Char? = s.getOrNull(pos)

        private inline fun <T> nested(block: () -> T): T {
            if (++depth > MAX_DEPTH) throw ParseError()
            try {
                return block()
            } finally {
                depth--
            }
        }

        private fun expression(): Double {
            var left = term()
            while (true) {
                left = when (peek()) {
                    '+' -> { pos++; left + term() }
                    '-' -> { pos++; left - term() }
                    else -> return left
                }
            }
        }

        private fun term(): Double {
            var left = factor()
            while (true) {
                left = when (peek()) {
                    '*' -> { pos++; left * factor() }
                    '/' -> {
                        pos++
                        val right = factor()
                        if (right == 0.0) throw ParseError()
                        left / right
                    }
                    else -> return left
                }
            }
        }

        // Parentheses and unary signs both recurse, so both count toward the depth cap.
        private fun factor(): Double = nested {
            when (val c = peek()) {
                '(' -> {
                    pos++
                    val v = expression()
                    if (peek() != ')') throw ParseError()
                    pos++
                    v
                }
                '-' -> { pos++; -factor() }
                '+' -> { pos++; factor() }
                else -> if (c != null && (c.isDigit() || c == '.')) number() else throw ParseError()
            }
        }

        private fun number(): Double {
            val start = pos
            while (pos < s.length && (s[pos].isDigit() || s[pos] == '.')) pos++
            val run = s.substring(start, pos)
            if (!NUMBER_RE.matches(run)) throw ParseError()
            return run.toDouble()
        }
    }
}

/** Which bounds a field has: calories ±9999, a macro 0..999 (server `MaxEntryCalories` / `MaxEntryMacro`). */
enum class AmountField(val min: Int, val max: Int) {
    Calories(-9999, 9999),
    Macro(0, 999),
}

/** One field's validation result: blank is valid with no value. */
sealed interface FieldCheck {
    /** [total] = round(value × quantity), what is sent; null when blank. */
    data class Ok(val total: Int?) : FieldCheck
    data object Invalid : FieldCheck
    data class Range(val min: Int, val max: Int) : FieldCheck
    data class Ambiguous(val whole: String?, val decimal: String) : FieldCheck
}

/**
 * Validates one entry-form field the way the web does (`validateEntryField`):
 * the expression's unrounded value is multiplied by [quantity] first and then
 * rounded, so 12.5 g × 2 is 25, not 26.
 */
fun checkAmount(field: AmountField, raw: String, quantity: Int = 1, decimalComma: Boolean = false): FieldCheck {
    if (raw.isBlank()) return FieldCheck.Ok(null)
    val q = quantity.coerceAtLeast(1)
    return when (val p = AmountExpression.parse(raw, decimalComma)) {
        is AmountExpression.Parsed.Ambiguous -> {
            val whole = AmountExpression.roundHalfAwayFromZero(p.whole.toDouble() * q)
            FieldCheck.Ambiguous(if (whole in field.min..field.max) p.whole else null, p.decimal)
        }
        AmountExpression.Parsed.Invalid -> FieldCheck.Invalid
        is AmountExpression.Parsed.Ok -> {
            val total = AmountExpression.roundHalfAwayFromZero(p.value * q)
            if (total < field.min || total > field.max) FieldCheck.Range(field.min, field.max) else FieldCheck.Ok(total.toInt())
        }
    }
}

/** The "= n" preview beside a field: what will be saved, or null when that is exactly what was typed. */
fun amountPreview(raw: String, quantity: Int = 1, decimalComma: Boolean = false): String? {
    if (raw.isBlank()) return null
    val p = AmountExpression.parse(raw, decimalComma) as? AmountExpression.Parsed.Ok ?: return null
    val saved = AmountExpression.roundHalfAwayFromZero(p.value * quantity.coerceAtLeast(1)).toString()
    return if (saved == raw.trim()) null else saved
}
