package to.schauer.schautrack.ui.today

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import kotlinx.datetime.isoDayNumber
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import to.schauer.schautrack.data.formatDateRange
import to.schauer.schautrack.data.formatDateSkeleton
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.platform.currentLocaleTag
import to.schauer.schautrack.platform.formatGroupedInt
import to.schauer.schautrack.resources.*
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius
import kotlin.math.roundToLong

/**
 * The Timeline (web Timeline): a week at a time with ‹ ›, a weekday header,
 * then one row per person (you, then everyone who shares nutrition), each with
 * a short summary and seven days. A day draws one ring per goal (calories
 * outermost, then the macros), each filling toward its own goal in its
 * colour; past a limit a ring turns the over colour. A day picks that person's
 * day; the picked day's goals are spelled out under the rows with Open day.
 */
@Composable
fun Timeline(s: TodayState, vm: TodayViewModel, onOpenDay: () -> Unit) {
    val c = LocalStColors.current
    val localeTag = currentLocaleTag()
    val firstDay = resolveFirstDay(s.me.user.weekStart, localeTag)
    LaunchedEffect(firstDay) { vm.setFirstDay(firstDay) }
    val dates = weekDates(s.today, s.firstDay, s.weekOffset)
    // The last week's rows stay in hand while the next loads; never draw them under the new dates.
    val loading = s.timelineWeek != dates.first()
    val rows = s.timeline.filter { row -> row.userId == null || s.links.any { it.userId == row.userId } }
    val specsByRow = rows.associate { it.userId to goalSpecs(it.days, it.goal) }

    StCard(Modifier.testTag("timeline")) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            WeekNav(s, vm, dates, localeTag)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.bleed().testTag("week-header")) {
                    for (d in weekdaysFrom(s.firstDay)) {
                        Text(
                            formatDateSkeleton(d, "EEEEE", localeTag), Modifier.weight(1f),
                            style = MaterialTheme.typography.labelSmall, color = c.mutedFg, textAlign = TextAlign.Center,
                        )
                    }
                }
                for (row in rows) {
                    val link = row.userId?.let { id -> s.links.firstOrNull { it.userId == id } }
                    PersonRow(
                        name = link?.displayName ?: stringResource(Res.string.dashboard__store_you),
                        userTag = row.userId?.toString() ?: "self",
                        row = row,
                        specs = specsByRow[row.userId].orEmpty(),
                        dates = dates,
                        today = vm.todayOf(row.userId),
                        loading = loading,
                        active = row.userId == s.viewUserId,
                        selected = s.selected,
                        onSelect = { vm.selectUser(row.userId) },
                        onDay = { d -> vm.pick(row.userId, d) },
                    )
                }
            }
            val viewedRow = rows.firstOrNull { it.userId == s.viewUserId }
            if (!loading && viewedRow != null && s.selected in dates && s.selected <= s.today) {
                val name = s.viewedLink?.displayName ?: stringResource(Res.string.dashboard__store_you)
                DetailLine(name, s.selected, viewedRow.days.firstOrNull { it.date == s.selected.toString() }, specsByRow[viewedRow.userId].orEmpty(), onOpenDay)
            }
            Legend(specsByRow.values.flatten())
        }
    }
}

/** ‹ "Dec 7 – 13" / "This week" ›; no week after this one, none more than a year back. */
@Composable
private fun WeekNav(s: TodayState, vm: TodayViewModel, dates: List<LocalDate>, localeTag: String) {
    val c = LocalStColors.current
    val ago = when (s.weekOffset) {
        0 -> stringResource(Res.string.dashboard__timeline_thisweek)
        -1 -> stringResource(Res.string.dashboard__timeline_lastweek)
        else -> pluralStringResource(Res.plurals.dashboard__timeline_weeksago, -s.weekOffset, (-s.weekOffset).toString())
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        StIconButton(
            LucideIcons.ChevronLeft, stringResource(Res.string.dashboard__timeline_previousweek), { vm.showWeek(s.weekOffset - 1) },
            Modifier.testTag("week-prev"), variant = StButtonVariant.Outline, enabled = s.weekOffset > -MAX_WEEKS_BACK,
        )
        Column(Modifier.weight(1f).testTag("week-title"), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                weekTitle(dates.first(), dates.last(), localeTag),
                style = MaterialTheme.typography.titleMedium.copy(fontFeatureSettings = "tnum"), color = c.cardFg, fontWeight = FontWeight.SemiBold,
            )
            Text(ago, style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
        }
        StIconButton(
            LucideIcons.ChevronRight, stringResource(Res.string.dashboard__timeline_nextweek), { vm.showWeek(s.weekOffset + 1) },
            Modifier.testTag("week-next"), variant = StButtonVariant.Outline, enabled = s.weekOffset < 0,
        )
    }
}

/** "Dec 7 – 13", "Nov 30 – Dec 6", "7.–13. Dez." (web weekTitle: the locale's own range format). */
fun weekTitle(first: LocalDate, last: LocalDate, localeTag: String): String = formatDateRange(first, last, "MMMd", localeTag)

/**
 * Lets the seven day cells reach 16dp into the card's padding, so each is at
 * least 44dp wide from a 360dp screen up (the web's WEEK_GRID_CLASS bleed).
 */
private fun Modifier.bleed(): Modifier = layout { measurable, constraints ->
    val extra = 16.dp.roundToPx()
    val w = constraints.maxWidth + extra
    val p = measurable.measure(constraints.copy(minWidth = w, maxWidth = w))
    layout(constraints.maxWidth, p.height) { p.place(-extra / 2, 0) }
}

/** One person: the name (underlined when theirs is the viewed day), the week's summary, seven days. */
@Composable
private fun PersonRow(
    name: String,
    userTag: String,
    row: TimelineRow,
    specs: List<GoalSpec>,
    dates: List<LocalDate>,
    today: LocalDate,
    loading: Boolean,
    active: Boolean,
    selected: LocalDate,
    onSelect: () -> Unit,
    onDay: (LocalDate) -> Unit,
) {
    val c = LocalStColors.current
    val byDate = if (loading) emptyMap() else row.days.associateBy { it.date }
    val summary = weekSummary(dates, byDate, today)
    val summaryText = when {
        loading || summary.avg == null -> null
        specs.any { it.metric == "calories" } -> stringResource(
            Res.string.dashboard__timeline_summary, formatGroupedInt(summary.avg), summary.onGoal.toString(), summary.days.toString(),
        )
        // Macro goals without a calorie goal: an average of kcal says nothing about them.
        specs.isNotEmpty() -> stringResource(Res.string.dashboard__timeline_summarygoals, summary.onGoal.toString(), summary.days.toString())
        else -> pluralStringResource(Res.plurals.dashboard__timeline_summarynogoal, summary.days, formatGroupedInt(summary.avg), summary.days.toString())
    }
    Column(Modifier.fillMaxWidth().testTag("share-card-$userTag")) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(
                Modifier.clickable(role = Role.Button, onClick = onSelect).heightIn(min = 44.dp).padding(vertical = 6.dp)
                    .semantics { this.selected = active },
                verticalArrangement = Arrangement.Center,
            ) {
                Text(name, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold), color = c.cardFg)
                Box(Modifier.padding(top = 2.dp).size(width = 24.dp, height = 2.dp).background(if (active) c.foreground else Color.Transparent))
            }
            Box(Modifier.weight(1f))
            if (summaryText != null) {
                Text(
                    summaryText, Modifier.testTag("week-summary-$userTag"),
                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"), color = c.mutedFg, textAlign = TextAlign.End,
                )
            }
        }
        Row(Modifier.bleed().testTag("week-grid-$userTag")) {
            for (date in dates) {
                Box(Modifier.weight(1f), contentAlignment = Alignment.Center) {
                    DayRings(
                        date = date,
                        day = byDate[date.toString()],
                        specs = specs,
                        isToday = date == today,
                        isFuture = date > today,
                        isSelected = active && date == selected,
                        tag = "day-$userTag-$date",
                        onClick = { onDay(date) },
                    )
                }
            }
        }
    }
}

/** A goal's name: "Calories", "Protein", … */
@Composable
private fun goalName(metric: String): String = Metric.fromKey(metric)?.let { macroLabel(it) } ?: metric

/**
 * One day (web DayRing): concentric rings, one per goal, the date number in
 * the middle. Colour is never the only cue: each ring's fill is its progress,
 * an over ring is dashed (red ones solid, a single one with an inner hairline),
 * and the label says every goal's numbers. Today is outlined; the picked day
 * takes the accent and a primary border; a future day is dotted and disabled.
 */
@Composable
private fun DayRings(
    date: LocalDate,
    day: DayStat?,
    specs: List<GoalSpec>,
    isToday: Boolean,
    isFuture: Boolean,
    isSelected: Boolean,
    tag: String,
    onClick: () -> Unit,
) {
    val c = LocalStColors.current
    val logged = day?.isLogged() == true
    val rings = if (specs.isNotEmpty()) goalRings(specs, day)
    else listOf(GoalRing("none", if (logged) 1f else 0f, RingState.Ok))
    val label = dayLabel(date, day, specs, isFuture)
    val shape = RoundedCornerShape(StRadius.lg)
    val border = when {
        isSelected -> c.primary
        isToday -> c.mutedFg
        else -> Color.Transparent
    }
    Box(
        Modifier.widthIn(max = 52.dp).fillMaxWidth().height(52.dp)
            .background(if (isSelected) c.accent else Color.Transparent, shape)
            .border(1.dp, border, shape)
            .clickable(enabled = !isFuture, role = Role.Button, onClick = onClick)
            .semantics {
                contentDescription = label
                this.selected = isSelected
            }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(40.dp)) { drawDayRings(rings, isFuture, c) }
        Text(
            "${date.day}",
            style = MaterialTheme.typography.labelMedium.copy(fontSize = if (rings.size >= 3) 11.sp else 13.sp, fontFeatureSettings = "tnum"),
            fontWeight = if (isToday) FontWeight.Bold else FontWeight.Medium,
            color = when {
                isFuture -> c.mutedFg.copy(alpha = 0.6f)
                logged || isToday -> c.foreground
                else -> c.mutedFg
            },
        )
    }
}

/** The arc colour of a ring: its metric's colour, or the over colour past a limit. */
private fun ringColor(ring: GoalRing, c: StColors): Color = when (ring.state) {
    RingState.Danger -> c.destructive
    RingState.Over -> c.warning
    RingState.Ok -> c.macro.of(ring.metric) ?: c.mutedFg
}

/** Draws [rings] in a 40-unit box (web DayRing's SVG): tracks, then arcs from 12 o'clock. */
private fun DrawScope.drawDayRings(rings: List<GoalRing>, isFuture: Boolean, c: StColors) {
    val u = size.minDimension / 40f
    val center = Offset(size.width / 2f, size.height / 2f)
    rings.forEachIndexed { i, ring ->
        val (r, w) = ringGeometry(i, rings.size)
        val tl = Offset(center.x - r * u, center.y - r * u)
        val sz = Size(2 * r * u, 2 * r * u)
        drawArc(
            c.border, 0f, 360f, false, tl, sz,
            style = Stroke(
                (if (isFuture) minOf(w, 2f) else w) * u,
                pathEffect = if (isFuture) PathEffect.dashPathEffect(floatArrayOf(2 * u, 4 * u)) else null,
            ),
        )
        if (isFuture || ring.fraction <= 0f) return@forEachIndexed
        val dashed = ring.state == RingState.Over
        drawArc(
            ringColor(ring, c), -90f, 360f * ring.fraction, false, tl, sz,
            style = Stroke(
                w * u,
                cap = if (dashed || ring.fraction >= 1f) StrokeCap.Butt else StrokeCap.Round,
                pathEffect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(6 * u, 4 * u)) else null,
            ),
        )
        // One ring has room for the red ring's inner hairline; stacked rings would touch it.
        if (ring.state == RingState.Danger && rings.size == 1) {
            val ir = r - w / 2 - 0.6f
            drawCircle(c.destructive, ir * u, center, style = Stroke(0.75f * u))
        }
    }
}

/**
 * The day's label (web DayRing aria-label): "2026-12-10: over goal, 1,930 kcal
 * of 2,200, Protein 142 of 150 g, Thu, Dec 10". The ISO date leads, as on the web.
 */
@Composable
private fun dayLabel(date: LocalDate, d: DayStat?, specs: List<GoalSpec>, isFuture: Boolean): String {
    val status = DotStatus.parse(d?.status)
    val r = d?.reason?.let(::dotReason)
    val st = stringResource(
        when {
            isFuture -> Res.string.dashboard__timeline_future
            // A missed target colours the day like an overshoot, but is not called "over goal" (web DayRing).
            r != null && !r.over -> Res.string.dashboard__daydot_status_missedtarget
            else -> when (status) {
                DotStatus.Under -> Res.string.dashboard__daydot_status_under
                DotStatus.Pending -> Res.string.dashboard__daydot_status_pending
                DotStatus.Over -> Res.string.dashboard__daydot_status_over
                DotStatus.OverThreshold -> Res.string.dashboard__daydot_status_overthreshold
                DotStatus.Zero -> Res.string.dashboard__daydot_status_zero
                DotStatus.None -> Res.string.dashboard__daydot_status_none
            }
        },
    )
    val parts = mutableListOf<String>()
    if (r != null && !isFuture) {
        parts += stringResource(
            if (r.over) Res.string.dashboard__daydot_reason_over else Res.string.dashboard__daydot_reason_under,
            goalName(r.metric), r.pct.toString(),
        )
    }
    if (d != null && d.isLogged() && !isFuture) {
        val kcal = specs.firstOrNull { it.metric == "calories" }
        parts += if (kcal != null) stringResource(Res.string.dashboard__timeline_kcalofgoal, formatGroupedInt(d.calories), formatGroupedInt(kcal.goal))
        else stringResource(Res.string.dashboard__timeline_kcal, formatGroupedInt(d.calories))
        for (sp in specs) {
            if (sp.metric == "calories") continue
            val total = d.goals.firstOrNull { it.metric == sp.metric }?.total ?: 0
            parts += stringResource(Res.string.dashboard__timeline_macroofgoal, goalName(sp.metric), formatGroupedInt(total), formatGroupedInt(sp.goal))
        }
    }
    return "$date: $st" + parts.joinToString("") { ", $it" } + ", ${formatDayShort(date)}"
}

/** "You · Thu, Dec 10" over "Protein 142 / 150 g · Fat 61 / 70 g · 1,930 / 2,200 kcal", and Open day. */
@Composable
private fun DetailLine(name: String, date: LocalDate, day: DayStat?, specs: List<GoalSpec>, onOpenDay: () -> Unit) {
    val c = LocalStColors.current
    val nothing = stringResource(Res.string.dashboard__timeline_legend_zero)
    val texts = if (day != null && day.isLogged()) {
        if (specs.isEmpty()) listOf(stringResource(Res.string.dashboard__timeline_kcal, formatGroupedInt(day.calories)) to RingState.Ok)
        else goalParts(specs, day).map { p ->
            val text = if (p.metric == "calories") stringResource(Res.string.dashboard__timeline_goalkcal, formatGroupedInt(p.total), formatGroupedInt(p.goal))
            else stringResource(Res.string.dashboard__timeline_goalmacro, goalName(p.metric), formatGroupedInt(p.total), formatGroupedInt(p.goal))
            text to p.over
        }
    } else emptyList()
    Column(Modifier.fillMaxWidth().testTag("timeline-detail")) {
        Box(Modifier.fillMaxWidth().height(1.dp).background(c.border))
        Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("$name · ${formatDayShort(date)}", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                Text(
                    if (texts.isEmpty()) buildAnnotatedString { append(nothing) } else buildAnnotatedString {
                        texts.forEachIndexed { i, (t, over) ->
                            if (i > 0) withStyle(SpanStyle(color = c.mutedFg, fontWeight = FontWeight.Normal)) { append(" · ") }
                            when (over) {
                                RingState.Over -> withStyle(SpanStyle(color = c.warning)) { append(t) }
                                RingState.Danger -> withStyle(SpanStyle(color = c.destructiveText)) { append(t) }
                                RingState.Ok -> append(t)
                            }
                        }
                    },
                    Modifier.testTag("timeline-detail-goals"),
                    style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"), fontWeight = FontWeight.SemiBold, color = c.cardFg,
                )
            }
            StButton(stringResource(Res.string.dashboard__timeline_openday), onOpenDay, Modifier.testTag("open-day"), variant = StButtonVariant.Outline)
        }
    }
}

/** The goals the rows draw, each in its colour, and the over colour when any is a limit. */
@Composable
private fun Legend(specs: List<GoalSpec>) {
    val c = LocalStColors.current
    val metrics = GOAL_ORDER.filter { m -> specs.any { it.metric == m } }
    if (metrics.isEmpty()) return
    FlowRow(
        Modifier.fillMaxWidth().testTag("timeline-legend"),
        horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        for (m in metrics) LegendItem(c.macro.of(m) ?: c.mutedFg, dashed = false, goalName(m), "legend-$m")
        if (specs.any { it.mode != "target" }) {
            LegendItem(c.warning, dashed = true, stringResource(Res.string.dashboard__timeline_legend_overlimit), "legend-over")
        }
    }
}

@Composable
private fun LegendItem(color: Color, dashed: Boolean, label: String, tag: String) {
    val c = LocalStColors.current
    Row(Modifier.testTag(tag), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Canvas(Modifier.size(14.dp)) {
            val u = size.minDimension / 14f
            val tl = Offset(2 * u, 2 * u)
            val sz = Size(10 * u, 10 * u)
            drawArc(c.border, 0f, 360f, false, tl, sz, style = Stroke(2 * u))
            drawArc(
                color, -90f, if (dashed) 360f else 252f, false, tl, sz,
                style = Stroke(
                    2 * u, cap = if (dashed) StrokeCap.Butt else StrokeCap.Round,
                    pathEffect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(2.5f * u, 1.5f * u)) else null,
                ),
            )
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
    }
}

/**
 * The SUNDAY-first regions of CLDR's weekData; every other region the app's
 * languages default to starts on Monday.
 */
private val SUNDAY_FIRST_REGIONS = setOf(
    "AG", "AS", "BD", "BR", "BS", "BT", "BW", "BZ", "CA", "CN", "CO", "DM", "DO", "ET", "GT", "GU", "HK", "HN", "ID",
    "IL", "IN", "JM", "JP", "KE", "KH", "KR", "LA", "MH", "MM", "MO", "MT", "MX", "MZ", "NI", "NP", "PA", "PE", "PH",
    "PK", "PR", "PT", "PY", "SA", "SG", "SV", "TH", "TT", "TW", "UM", "US", "VE", "VI", "WS", "YE", "ZA", "ZW",
)

/**
 * CLDR likely-subtags regions of the languages whose likely region starts the
 * week on Sunday: what the web's `Intl.Locale(tag).maximize()` gives a tag
 * without a region ("en" → en-US, "pt" → pt-BR). Every other language's likely
 * region (de-DE, es-ES, fr-FR, it-IT, nl-NL, pl-PL, …) starts on Monday.
 */
private val LIKELY_REGION = mapOf(
    "en" to "US", "pt" to "BR", "ja" to "JP", "zh" to "CN", "ko" to "KR", "he" to "IL", "iw" to "IL",
    "hi" to "IN", "th" to "TH", "id" to "ID", "in" to "ID", "fil" to "PH",
)

/**
 * The first day of the week for a BCP 47 tag, like the web's firstWeekday:
 * its region ("en-US" Sunday, "de-DE" and "en-GB" Monday), else the
 * language's likely region ("en" Sunday, "de" Monday).
 */
fun firstWeekday(localeTag: String): DayOfWeek {
    val parts = localeTag.split('-', '_')
    val region = parts.drop(1).firstOrNull { (it.length == 2 && it.all(Char::isLetter)) || (it.length == 3 && it.all(Char::isDigit)) }
        ?.uppercase()
        ?: LIKELY_REGION[parts.first().lowercase()]
    return if (region != null && region in SUNDAY_FIRST_REGIONS) DayOfWeek.SUNDAY else DayOfWeek.MONDAY
}

/** Seven dates, one per weekday, starting on [first] (for the column header). */
private fun weekdaysFrom(first: DayOfWeek): List<LocalDate> {
    // 2026-11-02 is a Monday.
    val monday = LocalDate(2026, 11, 2)
    return (0 until 7).map { i -> LocalDate.fromEpochDays(monday.toEpochDays() + (first.isoDayNumber - 1 + i) % 7) }
}

/** The web's day-dot reason: which way the metric missed its goal, and by how many percent. */
data class DotReasonText(val metric: String, val over: Boolean, val pct: Int)

fun dotReason(r: to.schauer.schautrack.data.model.DotReason): DotReasonText? {
    if (r.goal <= 0) return null
    val pct = (kotlin.math.abs(r.total - r.goal) * 100.0 / r.goal).roundToLong().toInt()
    return DotReasonText(r.metric, r.total > r.goal, pct)
}
