package to.schauer.schautrack.ui.design

import java.math.BigDecimal
import java.math.MathContext
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.log10
import kotlin.math.pow
import kotlin.math.sqrt

/**
 * The web's chart axis helpers (client/src/lib/chartScale.ts): round 1/2/5 x 10^n
 * ticks inside a domain, and a band clamped to it (never widening it).
 */
object ChartScale {
    /** Trims binary-float drift (0.1 * 3) to 12 significant digits, as the web's `clean`. */
    private fun clean(n: Double): Double = if (n.isFinite()) BigDecimal(n).round(MathContext(12)).toDouble() else n

    private val E10 = sqrt(50.0)
    private val E5 = sqrt(10.0)
    private val E2 = sqrt(2.0)

    fun niceStep(min: Double, max: Double, targetCount: Int = 6): Double {
        val span = abs(max - min)
        if (!span.isFinite() || span == 0.0) return 1.0
        val raw = span / maxOf(targetCount - 1, 1)
        val magnitude = 10.0.pow(floor(log10(raw)))
        val normalized = raw / magnitude
        val factor = when {
            normalized >= E10 -> 10.0
            normalized >= E5 -> 5.0
            normalized >= E2 -> 2.0
            else -> 1.0
        }
        return clean(factor * magnitude)
    }

    /** Round-numbered ticks lying inside [min, max]. */
    fun niceTicks(min: Double, max: Double, targetCount: Int = 6): List<Double> {
        if (!min.isFinite() || !max.isFinite()) return emptyList()
        val lo = minOf(min, max)
        val hi = maxOf(min, max)
        if (lo == hi) return listOf(clean(lo))
        val step = niceStep(lo, hi, targetCount)
        if (!step.isFinite() || step <= 0) return emptyList()
        val first = ceil(lo / step) * step
        val count = floor((hi - first) / step + 1e-9)
        if (!count.isFinite() || count < 0) return emptyList()
        return (0..count.toInt()).map { clean(first + it * step) }
    }

    /** A band clamped to the domain; null when it lies entirely outside (the legend drops it then). */
    fun clampRange(bandLo: Double, bandHi: Double, domainLo: Double, domainHi: Double): ClosedFloatingPointRange<Double>? {
        if (!listOf(bandLo, bandHi, domainLo, domainHi).all { it.isFinite() }) return null
        val lo = maxOf(minOf(bandLo, bandHi), minOf(domainLo, domainHi))
        val hi = minOf(maxOf(bandLo, bandHi), maxOf(domainLo, domainHi))
        return if (hi - lo > 0) lo..hi else null
    }
}
