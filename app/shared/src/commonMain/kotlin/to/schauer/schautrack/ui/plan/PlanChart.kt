package to.schauer.schautrack.ui.plan

import to.schauer.schautrack.data.formatDateMedium
import to.schauer.schautrack.data.formatDecimalFixed
import to.schauer.schautrack.data.ofEpochDay
import to.schauer.schautrack.data.toEpochDay
import to.schauer.schautrack.resources.*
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
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.ui.design.ChartScale
import to.schauer.schautrack.ui.design.ChartSeries
import to.schauer.schautrack.ui.design.LineChart
import to.schauer.schautrack.ui.design.LineDash
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.platform.formatMaxOneDecimal
import kotlinx.datetime.LocalDate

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
    /** Body fat on its own scale ([fatRange]), drawn in its own small chart under the weight chart. */
    val bodyFat: List<Pt>,
    val xRange: ClosedFloatingPointRange<Float>,
    val yRange: ClosedFloatingPointRange<Float>,
    val today: Float?,
    /** Round weight ticks inside [yRange] (the web's niceTicks, about 6). */
    val yTicks: List<Float> = emptyList(),
    /** Body-fat % ticks (about 3) for the body-fat chart's own axis. */
    val fatTicks: List<Float> = emptyList(),
    /** The body-fat chart's y domain; null with fewer than two readings (no body-fat chart then). */
    val fatRange: ClosedFloatingPointRange<Float>? = null,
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

/**
 * The plan curve up to the day it reaches [target], and no further (the web's
 * clampPlanToTarget): the weekly simulation overshoots on its last step and ran
 * the axis past the target date. The crossing is interpolated.
 */
fun clampPlanToTarget(plan: List<Pt>, target: Float?): List<Pt> {
    if (target == null || plan.size < 2) return plan
    val rising = target >= plan[0].second
    val out = mutableListOf(plan[0])
    for (i in 1 until plan.size) {
        val (pt, pw) = plan[i - 1]
        val (t, w) = plan[i]
        if (if (rising) w < target else w > target) { out += plan[i]; continue }
        val f = if (w == pw) 1f else (target - pw) / (w - pw)
        out += (pt + f * (t - pt)) to target
        break
    }
    return out
}

/** Null with fewer than two weigh-ins: the chart has nothing honest to draw (the web's no-data state). */
fun planChartData(plan: Plan, today: LocalDate, showBodyFat: Boolean = true): PlanChartData? {
    val pts = plan.series.mapNotNull { p ->
        runCatching { LocalDate.parse(p.date) }.getOrNull()?.let { Triple(it.toEpochDay().toFloat(), p.weight.toFloat(), p.bodyFat?.toFloat()) }
    }.sortedBy { it.first }
    if (pts.size < 2) return null
    val t0 = today.toEpochDay().toFloat()
    val target = plan.goal?.targetWeight?.toFloat()
    val curve = clampPlanToTarget(plan.computed?.planCurve.orEmpty().map { (t0 + it.week * 7f) to it.weight.toFloat() }, target)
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
    val bodyFat = if (fatRange != null) fat.map { it.first to it.third!! } else emptyList()
    val fatTicks = if (fatRange != null) {
        ChartScale.niceTicks(fatRange.start.toDouble(), fatRange.endInclusive.toDouble(), 3).map { it.toFloat() }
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
        fatRange = fatRange,
        band = band,
        last = pts.last().let { it.first to it.second },
    )
}

/** Exactly one decimal, in the device locale (the web's formatDecimal: 81.0, 25.0). */
fun fmtDecimal(v: Double): String = formatDecimalFixed(v, 1)

/** A day as the web's formatDay prints it (medium date, device locale). */
fun fmtDay(iso: String): String = runCatching {
    formatDateMedium(LocalDate.parse(iso))
}.getOrDefault(iso)

private fun fmtEpochDay(x: Float): String = formatDateMedium(LocalDate.ofEpochDay(x.toLong()))

/** The Plan page's "Weight Trend" card (full variant): chart, three date ticks, legend. */
@Composable
fun PlanChartCard(plan: Plan, today: LocalDate, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    val data = planChartData(plan, today)
    StCard(modifier.testTag("plan-chart"), title = stringResource(Res.string.dashboard__plan_chart_title)) {
        if (data == null) {
            Column(
                Modifier.fillMaxWidth().heightIn(min = 192.dp), verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(Modifier.size(48.dp).background(c.muted, CircleShape).border(1.dp, c.border, CircleShape), contentAlignment = Alignment.Center) {
                    Icon(PlanIcons.ChartLine, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(24.dp))
                }
                Text(
                    stringResource(Res.string.dashboard__plan_chart_nodatamessage), style = MaterialTheme.typography.bodyMedium,
                    color = c.mutedFg, textAlign = TextAlign.Center,
                )
            }
            return@StCard
        }
        val unit = plan.unit
        val title = buildString {
            append(stringResource(Res.string.dashboard__plan_chart_fulltitlebase))
            if (data.plan.isNotEmpty()) append(stringResource(Res.string.dashboard__plan_chart_fulltitleplancurvesuffix))
            data.target?.let { append(stringResource(Res.string.dashboard__plan_chart_fulltitletargetsuffix, fmtDecimal(it.toDouble()), unit)) }
            append(stringResource(Res.string.dashboard__plan_chart_fulltitleinunitsuffix, unit))
        }
        val series = buildList {
            add(ChartSeries(stringResource(Res.string.dashboard__plan_chart_legendactual), data.actual, c.chart[0]))
            if (data.plan.isNotEmpty()) add(ChartSeries(stringResource(Res.string.dashboard__plan_chart_legendplan), data.plan, c.chart[1], LineDash.Dashed))
            data.target?.let {
                add(ChartSeries(stringResource(Res.string.dashboard__plan_chart_legendtarget), listOf(data.xRange.start to it, data.xRange.endInclusive to it), c.chart[2], LineDash.Dotted, 1.5.dp))
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LineChart(
                series, Modifier.testTag("plan-chart-canvas"), height = 208.dp, xRange = data.xRange, yRange = data.yRange,
                yLabel = { formatMaxOneDecimal(it.toDouble()) }, markers = listOfNotNull(data.today), legend = false, description = title,
                yTicks = data.yTicks, band = data.band, highlight = data.last, highlightColor = c.chart[0],
            )
            Row(Modifier.fillMaxWidth().padding(start = 36.dp)) {
                val mid = (data.xRange.start + data.xRange.endInclusive) / 2
                Text(fmtEpochDay(data.xRange.start), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
                Text(fmtEpochDay(mid), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg, textAlign = TextAlign.Center)
                Text(fmtEpochDay(data.xRange.endInclusive), Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = c.mutedFg, textAlign = TextAlign.End)
            }
        }
        // Body fat in its own small chart on the same timeline (design review r1 #9),
        // not on a second % axis beside kg.
        data.fatRange?.let { fr ->
            Column(Modifier.testTag("plan-bodyfat-chart"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(Res.string.dashboard__plan_chart_legendbodyfat), style = MaterialTheme.typography.labelLarge, color = c.foreground)
                LineChart(
                    listOf(ChartSeries(stringResource(Res.string.dashboard__plan_chart_legendbodyfat), data.bodyFat, c.chart[4], width = 1.5.dp, dots = true)),
                    height = 88.dp, xRange = data.xRange, yRange = fr, yLabel = { "${formatMaxOneDecimal(it.toDouble())}%" },
                    legend = false, yTicks = data.fatTicks,
                )
            }
        }
        Legend(series, healthyRange = if (data.band != null) stringResource(Res.string.dashboard__plan_chart_legendhealthyrange) else null)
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
                // The band's own wash, as on the web (border-success/40 bg-success/15).
                Box(
                    Modifier.size(16.dp, 12.dp).background(c.success.copy(alpha = 0.15f), RoundedCornerShape(2.dp))
                        .border(1.dp, c.success.copy(alpha = 0.4f), RoundedCornerShape(2.dp)),
                )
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
            Text(stringResource(Res.string.dashboard__plan_chart_nodatamessage), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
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
