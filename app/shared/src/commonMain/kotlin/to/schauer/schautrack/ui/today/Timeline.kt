package to.schauer.schautrack.ui.today

import to.schauer.schautrack.data.daysBetween
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.DotReason
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.design.DayDot
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import kotlinx.datetime.isoDayNumber
import to.schauer.schautrack.data.formatDateSkeleton
import to.schauer.schautrack.platform.currentLocaleTag
import kotlin.math.roundToLong

private const val CUSTOM = -1

/**
 * The timeline (web Timeline in the History collapsible, collapsed by
 * default): range presets 7/14/30/60/120 plus Custom, then one strip of day
 * dots per person who shares nutrition. A dot selects that person's day; the
 * name switches the view and keeps the date.
 */
@Composable
fun Timeline(s: TodayState, vm: TodayViewModel) {
    val c = LocalStColors.current
    var open by rememberSaveable { mutableStateOf(false) }
    var showCustom by rememberSaveable { mutableStateOf(false) }
    val (from, to) = rangeDates(s.today, s.rangePreset, s.customFrom, s.customTo)
    val days = daysBetween(from, to).toInt() + 1
    StCard(Modifier.testTag("timeline")) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(Res.string.dashboard__dashboard_timelinetitle), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
            Text(pluralStringResource(Res.plurals.dashboard__dashboard_rangedays, days, days.toString()), style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"), color = c.mutedFg)
            StIconButton(
                LucideIcons.ChevronDown,
                stringResource(if (open) Res.string.dashboard__daycards_hidehistory else Res.string.dashboard__daycards_showhistory),
                { open = !open },
                Modifier.rotate(if (open) 180f else 0f).testTag("timeline-toggle"),
            )
        }
        if (!open) return@StCard
        // The presets fill one row; Custom sits on the next, as the web's wrapping group does at 390px.
        val customOn = showCustom || s.rangePreset == null
        StToggleGroup(
            selected = if (customOn) null else s.rangePreset,
            items = RANGE_PRESETS.map { it to pluralStringResource(Res.plurals.dashboard__dashboard_rangedays, it, it.toString()) },
            onSelect = { v ->
                showCustom = false
                vm.setRange(v)
            },
            modifier = Modifier.fillMaxWidth(), fill = true, testTagPrefix = "range",
        )
        StToggleGroup(
            selected = if (customOn) CUSTOM else null,
            items = listOf(CUSTOM to stringResource(Res.string.dashboard__dashboard_customrangebutton)),
            onSelect = { showCustom = true },
            testTagPrefix = "range",
        )
        if (showCustom) CustomRange(from, to, s.today) { a, b -> vm.setCustomRange(a, b) }
        val localeTag = currentLocaleTag()
        val firstDay = firstWeekday(localeTag)
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // The weekday of each column, once above every person's weeks.
            Row(Modifier.fillMaxWidth().testTag("week-header")) {
                for (d in weekdaysFrom(firstDay)) {
                    Text(
                        formatDateSkeleton(d, "EEEEE", localeTag), Modifier.weight(1f),
                        style = MaterialTheme.typography.labelSmall, color = c.mutedFg,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                }
            }
            for (row in s.timeline) {
                val link = row.userId?.let { id -> s.links.firstOrNull { it.userId == id } }
                if (row.userId != null && link == null) continue
                ShareStrip(
                    name = link?.displayName ?: stringResource(Res.string.dashboard__store_you),
                    userTag = row.userId?.toString() ?: "self",
                    days = row.days,
                    firstDay = firstDay,
                    today = s.today,
                    active = row.userId == s.viewUserId,
                    selected = s.selected,
                    onSelect = { vm.selectUser(row.userId) },
                    onDot = { d -> vm.pick(row.userId, d) },
                )
            }
        }
        TimelineLegend()
    }
}

/** What the dot colours mean (web Timeline legend). */
@Composable
private fun TimelineLegend() {
    val c = LocalStColors.current
    FlowRow(
        Modifier.fillMaxWidth().testTag("timeline-legend"),
        horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        for ((status, label) in listOf(
            DotStatus.Pending to Res.string.dashboard__timeline_legend_pending,
            DotStatus.Under to Res.string.dashboard__timeline_legend_under,
            DotStatus.Over to Res.string.dashboard__timeline_legend_over,
            DotStatus.OverThreshold to Res.string.dashboard__timeline_legend_overthreshold,
            DotStatus.Zero to Res.string.dashboard__timeline_legend_zero,
        )) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                DayDot(status, size = 10.dp)
                Text(stringResource(label), style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
            }
        }
    }
}

/**
 * The SUNDAY-first regions of CLDR's weekData; every other region the app's
 * languages default to starts on Monday. A tag without a region is Monday.
 */
private val SUNDAY_FIRST_REGIONS = setOf(
    "AG", "AS", "BD", "BR", "BS", "BT", "BW", "BZ", "CA", "CN", "CO", "DM", "DO", "ET", "GT", "GU", "HK", "HN", "ID",
    "IL", "IN", "JM", "JP", "KE", "KH", "KR", "LA", "MH", "MM", "MO", "MT", "MX", "MZ", "NI", "NP", "PA", "PE", "PH",
    "PK", "PR", "PT", "PY", "SA", "SG", "SV", "TH", "TT", "TW", "UM", "US", "VE", "VI", "WS", "YE", "ZA", "ZW",
)

/** The first day of the week for a BCP 47 tag's region ("en-US" Sunday, "de-DE" and "en-GB" Monday). */
fun firstWeekday(localeTag: String): DayOfWeek {
    val region = localeTag.split('-', '_').drop(1).firstOrNull { it.length == 2 && it.all(Char::isLetter) }?.uppercase()
    return if (region != null && region in SUNDAY_FIRST_REGIONS) DayOfWeek.SUNDAY else DayOfWeek.MONDAY
}

/**
 * [dates] as calendar weeks (web lib/weekGrid weekRows): rows of seven, oldest
 * first, column 0 on [first]; null pads the first and last week so every date
 * sits under its own weekday.
 */
fun weekRows(dates: List<LocalDate>, first: DayOfWeek): List<List<LocalDate?>> {
    val sorted = dates.sorted()
    if (sorted.isEmpty()) return emptyList()
    val lead = (sorted.first().dayOfWeek.isoDayNumber - first.isoDayNumber + 7) % 7
    val cells: MutableList<LocalDate?> = MutableList(lead) { null }
    cells += sorted
    while (cells.size % 7 != 0) cells += null
    return cells.chunked(7)
}

/** Seven dates, one per weekday, starting on [first] (for the column header). */
private fun weekdaysFrom(first: DayOfWeek): List<LocalDate> {
    // 2026-11-02 is a Monday.
    val monday = LocalDate(2026, 11, 2)
    return (0 until 7).map { i -> LocalDate.fromEpochDays(monday.toEpochDays() + (first.isoDayNumber - 1 + i) % 7) }
}

@Composable
private fun CustomRange(from: LocalDate, to: LocalDate, today: LocalDate, onApply: (LocalDate, LocalDate) -> Unit) {
    val c = LocalStColors.current
    var a by rememberSaveable { mutableStateOf(from.toString()) }
    var b by rememberSaveable { mutableStateOf(to.toString()) }
    var picking by rememberSaveable { mutableStateOf(0) }
    FlowRow(
        Modifier.fillMaxWidth().border(1.dp, c.border, RoundedCornerShape(StRadius.md)).padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        StButton(formatDayLong(LocalDate.parse(a)), { picking = 1 }, variant = StButtonVariant.Outline, size = StButtonSize.Sm, modifier = Modifier.testTag("range-start"))
        Text(stringResource(Res.string.dashboard__dashboard_customrangeto), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        StButton(formatDayLong(LocalDate.parse(b)), { picking = 2 }, variant = StButtonVariant.Outline, size = StButtonSize.Sm, modifier = Modifier.testTag("range-end"))
        StButton(
            stringResource(Res.string.dashboard__dashboard_customrangeapply), { onApply(LocalDate.parse(a), LocalDate.parse(b)) },
            size = StButtonSize.Sm, enabled = a <= b, modifier = Modifier.testTag("range-apply"),
        )
    }
    if (picking != 0) {
        DayPickerDialog(
            initial = LocalDate.parse(if (picking == 1) a else b), max = today,
            onPick = { d -> if (picking == 1) a = d.toString() else b = d.toString(); picking = 0 },
            onDismiss = { picking = 0 },
        )
    }
}

/** One person: the name (underlined when it is the viewed day) and the day dots, each a 44dp target. */
@Composable
private fun ShareStrip(
    name: String,
    userTag: String,
    days: List<DayStat>,
    firstDay: DayOfWeek,
    today: LocalDate,
    active: Boolean,
    selected: LocalDate,
    onSelect: () -> Unit,
    onDot: (LocalDate) -> Unit,
) {
    val c = LocalStColors.current
    Column(Modifier.fillMaxWidth().testTag("share-card-$userTag")) {
        Column(
            Modifier.clickable(role = Role.Button, onClick = onSelect).padding(vertical = 6.dp)
                .semantics { this.selected = active },
        ) {
            Text(name, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium), color = c.cardFg)
            Box(Modifier.padding(top = 2.dp).width(24.dp).height(2.dp).background(if (active) c.foreground else androidx.compose.ui.graphics.Color.Transparent))
        }
        // Calendar weeks, oldest on top, each column one weekday (design review r1 #8).
        val byDate = days.associateBy { it.date }
        Column(Modifier.fillMaxWidth().testTag("week-grid-$userTag")) {
            for (week in weekRows(days.map { LocalDate.parse(it.date) }, firstDay)) {
                Row(Modifier.fillMaxWidth()) {
                    for (date in week) {
                        val d = date?.let { byDate[it.toString()] }
                        Box(Modifier.weight(1f).height(44.dp), contentAlignment = Alignment.Center) {
                            if (date != null && d != null) {
                                val status = DotStatus.parse(d.status)
                                val label = dotLabel(d, status)
                                Box(
                                    Modifier.size(44.dp).clickable(role = Role.Button) { onDot(date) }
                                        .semantics { contentDescription = label }
                                        .testTag("dot-$userTag-${d.date}"),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    DayDot(status, selected = active && date == selected, today = date == today)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun dotLabel(d: DayStat, status: DotStatus): String {
    val r = d.reason?.let(::dotReason)
    // A missed target colours the dot like an overshoot, but is not called "over goal" (web DayDot).
    val st = stringResource(
        if (r != null && !r.over) Res.string.dashboard__daydot_status_missedtarget
        else when (status) {
            DotStatus.Under -> Res.string.dashboard__daydot_status_under
            DotStatus.Pending -> Res.string.dashboard__daydot_status_pending
            DotStatus.Over -> Res.string.dashboard__daydot_status_over
            DotStatus.OverThreshold -> Res.string.dashboard__daydot_status_overthreshold
            DotStatus.Zero -> Res.string.dashboard__daydot_status_zero
            DotStatus.None -> Res.string.dashboard__daydot_status_none
        },
    )
    val reason = r?.let {
        val metric = Metric.entries.firstOrNull { m -> m.key == it.metric }
        val name = when (metric) {
            null -> it.metric
            Metric.Calories -> stringResource(Res.string.dashboard__entries_calorieslabel)
            else -> macroLabel(metric)
        }
        stringResource(if (it.over) Res.string.dashboard__daydot_reason_over else Res.string.dashboard__daydot_reason_under, name, it.pct.toString())
    }
    return "${formatDayShort(LocalDate.parse(d.date))}: $st" + (reason?.let { ", $it" } ?: "")
}

/** The web's day-dot reason: which way the metric missed its goal, and by how many percent. */
data class DotReasonText(val metric: String, val over: Boolean, val pct: Int)

fun dotReason(r: DotReason): DotReasonText? {
    if (r.goal <= 0) return null
    val pct = (kotlin.math.abs(r.total - r.goal) * 100.0 / r.goal).roundToLong().toInt()
    return DotReasonText(r.metric, r.total > r.goal, pct)
}
