package to.schauer.schautrack.ui.design

import to.schauer.schautrack.platform.formatGroupedInt
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors

/**
 * A goal's status, coloured as on the web (lib/status.ts): success = on track
 * (`success`), warning = over within the threshold or under a target
 * (`warning`, dashed), danger = beyond the threshold (`destructive`), none = no
 * goal (muted, or the macro's own colour on a ring arc). Colour is never the
 * only cue: an icon or text goes with it, and the warning ring is dashed.
 */
enum class Status { Success, Warning, Danger, None }

/** The icon beside a goal delta, as the web's StatusIcon: a check when on track, a triangle
 *  for warning or over, nothing while neutral (a running day is not a warning). */
enum class StatusIconKind { Check, Alert }

fun statusIconKind(status: Status): StatusIconKind? = when (status) {
    Status.Success -> StatusIconKind.Check
    Status.Warning, Status.Danger -> StatusIconKind.Alert
    Status.None -> null
}

/** Day-dot status, the `/days` vocabulary. */
enum class DotStatus { Under, Pending, Over, OverThreshold, Zero, None;
    companion object {
        /** Parses the server's `status` (`under|pending|over|over_threshold|zero|none`); unknown → None. */
        fun parse(s: String?): DotStatus = when (s) {
            "under" -> Under
            "pending" -> Pending
            "over" -> Over
            "over_threshold" -> OverThreshold
            "zero" -> Zero
            else -> None
        }
    }
}

/** How a ring/bar draws a status: [color], [dashed] (6/4) and [hatched] (bars only). */
data class StatusStroke(val color: Color, val dashed: Boolean, val hatched: Boolean)

fun statusStroke(s: Status, c: StColors): StatusStroke = when (s) {
    Status.Success -> StatusStroke(c.success, dashed = false, hatched = false)
    Status.Warning -> StatusStroke(c.warning, dashed = true, hatched = false)
    Status.Danger -> StatusStroke(c.destructive, dashed = false, hatched = false)
    Status.None -> StatusStroke(c.mutedFg, dashed = false, hatched = false)
}

/**
 * The ring's full circle: the track under the arc, or with no goal the whole
 * hairline. The web's `stroke-muted` either way, whatever the macro's colour.
 */
@Suppress("UNUSED_PARAMETER")
fun ringCircleColor(hasGoal: Boolean, c: StColors, macroColor: Color?): Color = c.muted

/** The ring's arc (with a goal): the status stroke, or the macro's colour while there is no status (web ringStroke). */
fun ringArcColor(s: Status, c: StColors, macroColor: Color?): Color =
    if (s == Status.None && macroColor != null) macroColor else statusStroke(s, c).color

/** Text colour for a status figure ("x over"): destructive text only for danger. */
fun statusTextColor(s: Status, c: StColors): Color = when (s) {
    Status.Success -> c.success
    Status.Warning -> c.warning
    Status.Danger -> c.destructiveText
    Status.None -> c.mutedFg
}

/** The web's `.bg-hatch`: 135° stripes of [color], 3dp on, 4dp off, clipped to the bounds. */
fun Modifier.hatch(color: Color, on: Dp = 3.dp, off: Dp = 4.dp): Modifier = drawBehind {
    val period = (on + off).toPx()
    // Stripes run perpendicular to the 135° gradient axis: lines x + y = k.
    val diag = size.width + size.height
    val step = period * 1.41421356f
    val w = on.toPx()
    clipRect {
        var k = -step
        while (k < diag + step) {
            val c0 = k + w * 0.70710678f
            drawLine(color, Offset(c0, 0f), Offset(0f, c0), strokeWidth = w)
            k += step
        }
    }
}

/**
 * The web's Ring: a muted track and a status arc from 12 o'clock. Without a goal,
 * a 2dp hairline circle in the muted track colour with the value only, as on the
 * web (never the macro colour). [value]/[goal] in [unit].
 */
/** The ring's goal line, "/ 3,157" (grouped, spaced like the web's), the unit only when it is not kcal (design review r1 P3). */
fun ringGoalText(goal: Int, unit: String): String = "/ ${formatGroupedInt(goal)}${if (unit != "kcal") unit else ""}"

@Composable
fun StatusRing(
    value: Int,
    goal: Int?,
    status: Status,
    label: String,
    modifier: Modifier = Modifier,
    size: Dp = 76.dp,
    unit: String = "kcal",
    /** The macro's own colour: the arc takes it while there is a goal but no status (web ringStroke). */
    macroColor: Color? = null,
) {
    val c = LocalStColors.current
    val hasGoal = goal != null && goal > 0
    val pct = if (hasGoal) (value.toFloat() / goal!!).coerceIn(0f, 1f) else 0f
    val large = size >= 90.dp
    val sw = if (large) 7.dp else 5.5.dp
    val st = statusStroke(status, c)
    Column(
        modifier.semantics { contentDescription = "$label: $value${if (hasGoal) " / $goal" else ""} $unit" }.testTag("status-ring-${status.name.lowercase()}"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(Modifier.size(size), contentAlignment = Alignment.Center) {
            Canvas(Modifier.size(size)) {
                val stroke = sw.toPx()
                val inset = stroke / 2 + 2.dp.toPx()
                val arcSize = Size(this.size.width - inset * 2, this.size.height - inset * 2)
                val tl = Offset(inset, inset)
                drawArc(ringCircleColor(hasGoal, c, macroColor), 0f, 360f, false, tl, arcSize, style = Stroke(if (hasGoal) stroke else 2.dp.toPx()))
                if (hasGoal && pct > 0f) {
                    drawArc(
                        ringArcColor(status, c, macroColor), -90f, 360f * pct, false, tl, arcSize,
                        style = Stroke(
                            stroke,
                            cap = if (st.dashed) StrokeCap.Butt else StrokeCap.Round,
                            pathEffect = if (st.dashed) PathEffect.dashPathEffect(floatArrayOf(6.dp.toPx(), 4.dp.toPx())) else null,
                        ),
                    )
                }
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    formatGroupedInt(value), fontWeight = FontWeight.SemiBold, color = c.foreground,
                    style = if (large) MaterialTheme.typography.headlineSmall.copy(letterSpacing = 0.sp, fontFeatureSettings = "tnum")
                    else MaterialTheme.typography.labelLarge.copy(fontFeatureSettings = "tnum"),
                )
                if (hasGoal) {
                    Text(
                        ringGoalText(goal!!, unit), color = c.mutedFg,
                        style = if (large) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodySmall.copy(fontSize = 10.sp, lineHeight = 12.sp),
                    )
                }
            }
        }
        Text(
            label, Modifier.padding(top = 6.dp), color = c.mutedFg,
            style = if (large) MaterialTheme.typography.labelLarge else MaterialTheme.typography.labelMedium,
        )
    }
}

/**
 * One macro: label, "value / goal unit" (or the status text), and an 8dp bar —
 * success, warning, destructive or muted-foreground by [status], as the web's
 * STATUS_BAR. [swatch], the macro's own colour, sits in front of the label.
 */
@Composable
fun MacroBar(
    label: String,
    value: Int,
    goal: Int?,
    status: Status,
    modifier: Modifier = Modifier,
    unit: String = "g",
    trailing: String? = null,
    swatch: Color? = null,
) {
    val c = LocalStColors.current
    val st = statusStroke(status, c)
    val pct = if (goal != null && goal > 0) (value.toFloat() / goal).coerceIn(0f, 1f) else 0f
    Column(modifier.fillMaxWidth().testTag("macro-bar-${status.name.lowercase()}"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (swatch != null) Box(Modifier.padding(end = 6.dp).size(8.dp).clip(CircleShape).background(swatch))
            Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
            // The web's row: the value in semibold foreground, "/ goal unit" muted.
            Text(
                trailing?.let { androidx.compose.ui.text.AnnotatedString(it) } ?: buildAnnotatedString {
                    withStyle(SpanStyle(color = c.foreground, fontWeight = FontWeight.SemiBold)) { append(value.toString()) }
                    withStyle(SpanStyle(color = c.mutedFg)) { append(if (goal != null) " / $goal $unit" else " $unit") }
                },
                style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"),
                color = c.foreground,
            )
        }
        Box(Modifier.fillMaxWidth().height(8.dp).clip(CircleShape).background(c.muted)) {
            val fill = Modifier.fillMaxHeight().fillMaxWidth(if (goal == null) 0f else pct).clip(CircleShape)
            // No verdict yet (today, still open): the macro's own colour, as the ring does.
            val color = if (status == Status.None && swatch != null) swatch else st.color
            Box(if (st.hatched) fill.hatch(c.foreground) else fill.background(color))
        }
    }
}

/**
 * A timeline day dot: under = success, over = warning,
 * over_threshold = destructive, zero = muted, none = dashed border. [selected]
 * adds a 2dp ring at a 2dp offset; [today] a 2dp underline.
 */
@Composable
fun DayDot(
    status: DotStatus,
    modifier: Modifier = Modifier,
    selected: Boolean = false,
    today: Boolean = false,
    size: Dp = 12.dp,
) {
    val c = LocalStColors.current
    Column(modifier.testTag("day-dot-${status.name.lowercase()}"), horizontalAlignment = Alignment.CenterHorizontally) {
        val ring = if (selected) Modifier.border(2.dp, c.foreground, CircleShape).padding(4.dp) else Modifier.padding(4.dp)
        Box(ring) {
            val dot = Modifier.size(size).clip(CircleShape)
            when (status) {
                DotStatus.Under -> Box(dot.background(c.success))
                DotStatus.Over -> Box(dot.background(c.warning))
                DotStatus.OverThreshold -> Box(dot.background(c.destructive))
                DotStatus.Zero -> Box(dot.background(c.muted))
                // Today, still open: an outlined muted dot, neither a verdict nor "nothing logged".
                DotStatus.Pending -> Box(dot.background(c.muted).border(2.dp, c.mutedFg.copy(alpha = 0.6f), CircleShape))
                DotStatus.None -> Canvas(Modifier.size(size)) {
                    drawCircle(
                        c.border, radius = this.size.minDimension / 2 - 0.5.dp.toPx(),
                        style = Stroke(1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(2.dp.toPx(), 2.dp.toPx()))),
                    )
                }
            }
        }
        Box(Modifier.padding(top = 2.dp).width(size).height(2.dp).background(if (today) c.foreground else Color.Transparent))
    }
}
