package to.schauer.schautrack.ui.plan

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.R
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.ui.design.AxisTick
import to.schauer.schautrack.ui.design.ChartScale
import to.schauer.schautrack.ui.design.ChartSeries
import to.schauer.schautrack.ui.design.LineChart
import to.schauer.schautrack.ui.design.LineDash
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.theme.LocalStColors
import java.text.NumberFormat
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** x is the epoch day; y the weight in the plan's unit (body fat rescaled into the weight band, read off the right-hand axis). */
typealias Pt = Pair<Float, Float>

/**
 * What the Plan chart draws, computed from GET /plan as the web's PlanChart
 * does: actual weights, the plan curve from today (week offsets), the target
 * line, body fat on its own scale (min span 5 points) mapped into the weight
 * band, and the today marker where history meets the projection.
 */
data class PlanChartData(
    val actual: List<Pt>,
    val plan: List<Pt>,
    val target: Float?,
    val bodyFat: List<Pt>,
    val xRange: ClosedFloatingPointRange<Float>,
    val yRange: ClosedFloatingPointRange<Float>,
    val today: Float?,
    /** Round weight ticks inside [yRange] (the web's niceTicks, about 6). */
    val yTicks: List<Float> = emptyList(),
    /** Body-fat % ticks (about 3) placed at their y in the weight band, for the right-hand axis. */
    val fatTicks: List<Pair<Float, Float>> = emptyList(),
    /** The healthy weight range clamped to [yRange]; null when it lies outside (no legend entry then). */
    val band: ClosedFloatingPointRange<Float>? = null,
    /** The last weigh-in, highlighted. */
    val last: Pt? = null,
)

/** The domain padded by [pad] of its span (or ±1 around a flat line), as the web's paddedDomain. */
private fun padded(lo: Float, hi: Float, pad: Float): ClosedFloatingPointRange<Float> {
    if (hi - lo < 1e-6f) return (lo - 1f)..(hi + 1f)
    val p = (hi - lo) * pad
    return (lo - p)..(hi + p)
}

/** Null with fewer than two weigh-ins: the chart has nothing honest to draw (the web's no-data state). */
fun planChartData(plan: Plan, today: LocalDate, showBodyFat: Boolean = true): PlanChartData? {
    val pts = plan.series.mapNotNull { p ->
        runCatching { LocalDate.parse(p.date) }.getOrNull()?.let { Triple(it.toEpochDay().toFloat(), p.weight.toFloat(), p.bodyFat?.toFloat()) }
    }.sortedBy { it.first }
    if (pts.size < 2) return null
    val t0 = today.toEpochDay().toFloat()
    val curve = plan.computed?.planCurve.orEmpty().map { (t0 + it.week * 7f) to it.weight.toFloat() }
    val target = plan.goal?.targetWeight?.toFloat()
    val ys = pts.map { it.second } + curve.map { it.second } + listOfNotNull(target)
    val yr = padded(ys.min(), ys.max(), 0.08f)
    val xs = pts.map { it.first } + curve.map { it.first }
    val xr = xs.min()..maxOf(xs.max(), xs.min() + 1f)

    val fat = if (showBodyFat) pts.filter { it.third != null } else emptyList()
    val fatRange = if (fat.size >= 2) {
        var lo = fat.minOf { it.third!! }
        var hi = fat.maxOf { it.third!! }
        if (hi - lo < 5f) {
            val mid = (lo + hi) / 2
            lo = mid - 2.5f; hi = mid + 2.5f
        }
        padded(lo, hi, 0.08f)
    } else null
    fun fatY(v: Float) = fatRange!!.let { fr -> yr.start + (v - fr.start) / (fr.endInclusive - fr.start) * (yr.endInclusive - yr.start) }
    val bodyFat = if (fatRange != null) fat.map { it.first to fatY(it.third!!) } else emptyList()
    val fatTicks = if (fatRange != null) {
        ChartScale.niceTicks(fatRange.start.toDouble(), fatRange.endInclusive.toDouble(), 3).map { fatY(it.toFloat()) to it.toFloat() }
    } else emptyList()
    val band = plan.healthyRange?.let { h ->
        ChartScale.clampRange(h.min, h.max, yr.start.toDouble(), yr.endInclusive.toDouble())?.let { it.start.toFloat()..it.endInclusive.toFloat() }
    }

    return PlanChartData(
        actual = pts.map { it.first to it.second },
        plan = if (curve.size >= 2) curve else emptyList(),
        target = target,
        bodyFat = bodyFat,
        xRange = xr,
        yRange = yr,
        today = t0.takeIf { curve.isNotEmpty() && it >= xr.start && it <= xr.endInclusive },
        yTicks = ChartScale.niceTicks(yr.start.toDouble(), yr.endInclusive.toDouble(), 6).map { it.toFloat() },
        fatTicks = fatTicks,
        band = band,
        last = pts.last().let { it.first to it.second },
    )
}

/** Exactly one decimal, in the device locale (the web's formatDecimal: 81.0, 25.0). */
fun fmtDecimal(v: Double): String = NumberFormat.getNumberInstance().apply { maximumFractionDigits = 1; minimumFractionDigits = 1 }.format(v)

/** A day as the web's formatDay prints it (medium date, device locale). */
fun fmtDay(iso: String): String = runCatching {
    LocalDate.parse(iso).format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM))
}.getOrDefault(iso)

private fun fmtEpochDay(x: Float): String = LocalDate.ofEpochDay(x.toLong()).format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM))

/** The Plan page's "Weight Trend" card (full variant): chart, three date ticks, legend. */
@Composable
fun PlanChartCard(plan: Plan, today: LocalDate, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    val data = planChartData(plan, today)
    StCard(modifier.testTag("plan-chart"), title = stringResource(R.string.dashboard__plan_chart_title)) {
        if (data == null) {
            Column(
                Modifier.fillMaxWidth().heightIn(min = 192.dp), verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(Modifier.size(48.dp).background(c.muted, CircleShape).border(1.dp, c.border, CircleShape), contentAlignment = Alignment.Center) {
                    Icon(PlanIcons.ChartLine, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(24.dp))
                }
                Text(
                    stringResource(R.string.dashboard__plan_chart_nodatamessage), style = MaterialTheme.typography.bodyMedium,
                    color = c.mutedFg, textAlign = TextAlign.Center,
                )
            }
            return@StCard
        }
        val unit = plan.unit
        val title = buildString {
            append(stringResource(R.string.dashboard__plan_chart_fulltitlebase))
            if (data.plan.isNotEmpty()) append(stringResource(R.string.dashboard__plan_chart_fulltitleplancurvesuffix))
            data.target?.let { append(stringResource(R.string.dashboard__plan_chart_fulltitletargetsuffix, fmtDecimal(it.toDouble()), unit)) }
            append(stringResource(R.string.dashboard__plan_chart_fulltitleinunitsuffix, unit))
        }
        val series = buildList {
            add(ChartSeries(stringResource(R.string.dashboard__plan_chart_legendactual), data.actual, c.chart[0]))
            if (data.plan.isNotEmpty()) add(ChartSeries(stringResource(R.string.dashboard__plan_chart_legendplan), data.plan, c.chart[1], LineDash.Dashed))
            data.target?.let {
                add(ChartSeries(stringResource(R.string.dashboard__plan_chart_legendtarget), listOf(data.xRange.start to it, data.xRange.endInclusive to it), c.chart[2], LineDash.Dotted, 1.5.dp))
            }
            if (data.bodyFat.isNotEmpty()) add(ChartSeries(stringResource(R.string.dashboard__plan_chart_legendbodyfat), data.bodyFat, c.chart[4], width = 1.5.dp, dots = true))
        }
        val plain = NumberFormat.getNumberInstance().apply { maximumFractionDigits = 1; isGroupingUsed = false }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LineChart(
                series, Modifier.testTag("plan-chart-canvas"), height = 208.dp, xRange = data.xRange, yRange = data.yRange,
                yLabel = { plain.format(it.toDouble()) }, markers = listOfNotNull(data.today), legend = false, description = title,
                yTicks = data.yTicks, band = data.band, highlight = data.last, highlightColor = c.chart[0],
                rightTicks = data.fatTicks.map { (y, pct) -> AxisTick(y, "${plain.format(pct.toDouble())}%") },
            )
            Row(Modifier.fillMaxWidth().padding(start = 36.dp)) {
                val mid = (data.xRange.start + data.xRange.endInclusive) / 2
                Text(fmtEpochDay(data.xRange.start), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
                Text(fmtEpochDay(mid), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg, textAlign = TextAlign.Center)
                Text(fmtEpochDay(data.xRange.endInclusive), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg, textAlign = TextAlign.End)
            }
        }
        Legend(series, healthyRange = if (data.band != null) stringResource(R.string.dashboard__plan_chart_legendhealthyrange) else null)
    }
}

/** The web's legend: wraps, swatch drawn with the series' own stroke. */
@Composable
private fun Legend(series: List<ChartSeries>, healthyRange: String?) {
    val c = LocalStColors.current
    androidx.compose.foundation.layout.FlowRow(
        Modifier.fillMaxWidth().testTag("plan-chart-legend"),
        horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for (s in series) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Canvas(Modifier.size(20.dp, 10.dp)) {
                    drawLine(
                        s.color, Offset(2f, size.height / 2), Offset(size.width - 2f, size.height / 2), strokeWidth = 2.dp.toPx(),
                        cap = StrokeCap.Round,
                        pathEffect = if (s.dash == LineDash.Solid) null
                        else androidx.compose.ui.graphics.PathEffect.dashPathEffect(floatArrayOf(s.dash.on.dp.toPx(), s.dash.off.dp.toPx())),
                    )
                }
                Text(s.name, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
            }
        }
        if (healthyRange != null) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.testTag("plan-chart-legend-band")) {
                // The web's band swatch: h-3 w-4 rounded-sm border bg-muted.
                Box(Modifier.size(16.dp, 12.dp).background(c.muted, RoundedCornerShape(2.dp)).border(1.dp, c.border, RoundedCornerShape(2.dp)))
                Text(healthyRange, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
            }
        }
    }
}

/** The web's spark variant (Today's PlanCard): history only, no axes, padded 15%. */
@Composable
fun PlanSparkline(plan: Plan, modifier: Modifier = Modifier, height: Dp = 64.dp) {
    val c = LocalStColors.current
    val pts = plan.series.mapNotNull { p -> runCatching { LocalDate.parse(p.date).toEpochDay().toFloat() to p.weight.toFloat() }.getOrNull() }
        .sortedBy { it.first }
    if (pts.size < 2) {
        Box(modifier.fillMaxWidth().height(height), contentAlignment = Alignment.Center) {
            Text(stringResource(R.string.dashboard__plan_chart_nodatamessage), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
        }
        return
    }
    val ys = pts.map { it.second } + listOfNotNull(plan.goal?.targetWeight?.toFloat())
    val yr = padded(ys.min(), ys.max(), 0.15f)
    val x0 = pts.first().first
    val x1 = maxOf(pts.last().first, x0 + 1f)
    Canvas(modifier.fillMaxWidth().height(height).testTag("plan-sparkline")) {
        val pad = 3.dp.toPx()
        fun px(x: Float) = pad + (x - x0) / (x1 - x0) * (size.width - 2 * pad)
        fun py(y: Float) = size.height - pad - (y - yr.start) / (yr.endInclusive - yr.start) * (size.height - 2 * pad)
        val path = Path()
        pts.forEachIndexed { i, (x, y) -> if (i == 0) path.moveTo(px(x), py(y)) else path.lineTo(px(x), py(y)) }
        drawPath(path, c.chart[0], style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}
