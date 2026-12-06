package to.schauer.schautrack.ui.design

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors

/** Line patterns of the redesign's chart spec: actual solid, plan dashed 6/4, target dotted 2/4. */
enum class LineDash(val on: Float, val off: Float) { Solid(0f, 0f), Dashed(6f, 4f), Dotted(2f, 4f) }

/** One line. [points] are (x, y) in data units; gaps are separate series. */
data class ChartSeries(
    val name: String,
    val points: List<Pair<Float, Float>>,
    val color: Color,
    val dash: LineDash = LineDash.Solid,
    val width: Dp = 2.dp,
)

/** Nice y bounds: the data range padded by 5%, or ±1 around a flat line. */
fun chartYRange(series: List<ChartSeries>): ClosedFloatingPointRange<Float> {
    val ys = series.flatMap { s -> s.points.map { it.second } }
    if (ys.isEmpty()) return 0f..1f
    val lo = ys.min()
    val hi = ys.max()
    if (hi - lo < 1e-6f) return (lo - 1f)..(hi + 1f)
    val pad = (hi - lo) * 0.05f
    return (lo - pad)..(hi + pad)
}

/**
 * A Canvas line chart, no chart library: horizontal grid lines in `border`,
 * y labels in muted-foreground, one path per series with its dash, and optional
 * vertical [markers] (e.g. today) as dashed `border` lines. A legend row follows.
 */
@Composable
fun LineChart(
    series: List<ChartSeries>,
    modifier: Modifier = Modifier,
    height: Dp = 200.dp,
    xRange: ClosedFloatingPointRange<Float>? = null,
    yRange: ClosedFloatingPointRange<Float>? = null,
    gridLines: Int = 4,
    yLabel: (Float) -> String = { it.toInt().toString() },
    markers: List<Float> = emptyList(),
    legend: Boolean = true,
    description: String? = null,
) {
    val c = LocalStColors.current
    val measurer = rememberTextMeasurer()
    val labelStyle = MaterialTheme.typography.bodySmall.copy(color = c.mutedFg)
    val xs = series.flatMap { s -> s.points.map { it.first } }
    val xr = xRange ?: if (xs.isEmpty()) 0f..1f else xs.min()..maxOf(xs.max(), xs.min() + 1f)
    val yr = yRange ?: chartYRange(series)
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Canvas(
            Modifier.fillMaxWidth().height(height).semantics { if (description != null) contentDescription = description },
        ) {
            val labelW = 36.dp.toPx()
            val top = 6.dp.toPx()
            val bottom = size.height - 6.dp.toPx()
            val left = labelW
            val right = size.width
            fun px(x: Float) = left + (x - xr.start) / (xr.endInclusive - xr.start) * (right - left)
            fun py(y: Float) = bottom - (y - yr.start) / (yr.endInclusive - yr.start) * (bottom - top)
            for (i in 0..gridLines) {
                val v = yr.start + (yr.endInclusive - yr.start) * i / gridLines
                val y = py(v)
                drawLine(c.border, Offset(left, y), Offset(right, y), strokeWidth = 1.dp.toPx())
                val t = measurer.measure(yLabel(v), labelStyle)
                drawText(t, topLeft = Offset(0f, (y - t.size.height / 2f).coerceIn(0f, size.height - t.size.height)))
            }
            for (m in markers) {
                val x = px(m)
                drawLine(
                    c.mutedFg, Offset(x, top), Offset(x, bottom), strokeWidth = 1.dp.toPx(),
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 3.dp.toPx())),
                )
            }
            for (s in series) {
                if (s.points.isEmpty()) continue
                val path = Path()
                s.points.forEachIndexed { i, (x, y) -> if (i == 0) path.moveTo(px(x), py(y)) else path.lineTo(px(x), py(y)) }
                if (s.points.size == 1) {
                    drawCircle(s.color, radius = s.width.toPx() * 1.5f, center = Offset(px(s.points[0].first), py(s.points[0].second)))
                } else {
                    drawPath(
                        path, s.color,
                        style = Stroke(
                            s.width.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round,
                            pathEffect = if (s.dash == LineDash.Solid) null
                            else PathEffect.dashPathEffect(floatArrayOf(s.dash.on.dp.toPx(), s.dash.off.dp.toPx())),
                        ),
                    )
                }
            }
        }
        if (legend && series.isNotEmpty()) {
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                for (s in series) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Canvas(Modifier.width(16.dp).height(8.dp)) {
                            drawLine(
                                s.color, Offset(0f, size.height / 2), Offset(size.width, size.height / 2), strokeWidth = 2.dp.toPx(),
                                pathEffect = if (s.dash == LineDash.Solid) null
                                else PathEffect.dashPathEffect(floatArrayOf(s.dash.on.dp.toPx(), s.dash.off.dp.toPx())),
                            )
                        }
                        Text(s.name, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                    }
                }
            }
        }
    }
}

