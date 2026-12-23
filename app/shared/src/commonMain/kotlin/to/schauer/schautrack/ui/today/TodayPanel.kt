package to.schauer.schautrack.ui.today

import kotlin.time.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.toLocalDateTime
import to.schauer.schautrack.data.formatDateSkeleton
import to.schauer.schautrack.platform.currentLocaleTag
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SelectableDates
import androidx.compose.material3.Text
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StatusIconKind
import to.schauer.schautrack.ui.design.statusIconKind
import to.schauer.schautrack.ui.design.MacroBar
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.Status
import to.schauer.schautrack.ui.design.StatusRing
import to.schauer.schautrack.ui.design.statusTextColor
import to.schauer.schautrack.ui.theme.LocalStColors
import kotlinx.datetime.LocalDate

/**
 * The summary card (web TodayPanel): the calorie ring with its delta line on
 * the left, one bar per enabled macro on the right. Deltas only on your own
 * day: on a linked day the goals are not the ones the totals are judged by.
 */
@Composable
fun TodayPanel(s: TodayState, onOpenSettings: () -> Unit) {
    val c = LocalStColors.current
    if (!s.caloriesEnabled && s.enabledMacros.isEmpty()) {
        StCard(Modifier.testTag("today-summary")) {
            Text(stringResource(Res.string.dashboard__dashboard_nonutrientstracked), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            Text(
                stringResource(Res.string.dashboard__dashboard_enabletrackinglink),
                Modifier.clickable(onClick = onOpenSettings),
                style = MaterialTheme.typography.bodyMedium.copy(textDecoration = TextDecoration.Underline), color = c.foreground,
            )
        }
        return
    }
    StCard(Modifier.testTag("today-summary")) {
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            // Large text on a small display left the bars a few dp: one letter per line, the
            // ring pushed out. When the bars would get less than their minimum (which grows
            // with the font scale), the ring goes above them.
            val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
            if (s.caloriesEnabled && s.enabledMacros.isNotEmpty() && maxWidth < RING_COLUMN + MIN_BARS_WIDTH * fontScale) {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    CalorieColumn(s)
                    MacroColumn(s, Modifier.fillMaxWidth())
                }
            } else {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = if (s.enabledMacros.isEmpty()) Arrangement.Center else Arrangement.spacedBy(20.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (s.caloriesEnabled) CalorieColumn(s)
                    if (s.enabledMacros.isNotEmpty()) MacroColumn(s, Modifier.weight(1f))
                }
            }
        }
    }
}

/** The ring's column and the gap beside it. */
private val RING_COLUMN = 132.dp

/** The narrowest the macro bars may get at font scale 1 (a 360dp phone keeps them beside the ring). */
private val MIN_BARS_WIDTH = 140.dp

@Composable
private fun CalorieColumn(s: TodayState) {
    val c = LocalStColors.current
    Column(Modifier.testTag("calorie-column"), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        StatusRing(
            value = s.totalCalories, goal = s.calorieGoal, status = s.calorieStatus,
            label = stringResource(Res.string.dashboard__entries_calorieslabel), size = 112.dp,
            macroColor = c.macro.kcal,
        )
        val delta = if (s.canEdit) goalDelta(s.totalCalories, s.calorieGoal, s.me.user.goalModes.calories) else null
        if (delta != null) DeltaLine(delta, s.calorieStatus)
    }
}

@Composable
private fun MacroColumn(s: TodayState, modifier: Modifier) {
    val c = LocalStColors.current
    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        for (m in s.enabledMacros) if (s.macroShared(m)) {
            val goal = s.macroGoal(m)
            Column(Modifier.testTag("macro-row-${m.key}"), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                MacroBar(label = macroLabel(m), value = s.macroTotal(m), goal = goal, status = s.macroStatusOf(m), swatch = c.macro.of(m.key))
                val d = if (s.canEdit) goalDelta(s.macroTotal(m), goal, s.me.user.goalModes[m]) else null
                if (d != null) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        DeltaLine(d, s.macroStatusOf(m), small = true, tag = "macro-delta-${m.key}")
                    }
                }
            }
        }
        val unshared = s.enabledMacros.filterNot { s.macroShared(it) }
        if (unshared.isNotEmpty()) NotSharedLine(unshared)
    }
}

/**
 * A linked account's macros it does not track, named in one line (web
 * TodayPanel): a "Not shared" row per macro filled the card with non-data.
 */
@Composable
private fun NotSharedLine(macros: List<Metric>) {
    val c = LocalStColors.current
    val names = macros.map { macroLabel(it) }.joinToString(", ")
    Text(
        stringResource(Res.string.dashboard__today_notsharedmacros, names), style = MaterialTheme.typography.bodyMedium,
        color = c.mutedFg, modifier = Modifier.testTag("macros-not-shared"),
    )
}

/** "480 left" / "+24 over" / "30 to go" / "Goal met", with the status icon and colour. */
@Composable
private fun DeltaLine(d: GoalDelta, status: Status, small: Boolean = false, tag: String = "calorie-delta") {
    val c = LocalStColors.current
    val color = statusTextColor(status, c)
    Row(Modifier.testTag(tag), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        statusIconKind(status)?.let { kind ->
            Icon(
                if (kind == StatusIconKind.Check) LucideIcons.Check else LucideIcons.TriangleAlert, null,
                tint = color, modifier = Modifier.size(if (small) 12.dp else 14.dp),
            )
        }
        Text(
            deltaText(d),
            style = (if (small) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyMedium).copy(fontFeatureSettings = "tnum"),
            color = color,
        )
    }
}

@Composable
fun deltaText(d: GoalDelta): String = when (d) {
    is GoalDelta.Left -> stringResource(Res.string.dashboard__today_left, d.amount.toString())
    is GoalDelta.Over -> stringResource(Res.string.dashboard__today_over, d.amount.toString())
    is GoalDelta.ToGo -> stringResource(Res.string.dashboard__today_togo, d.amount.toString())
    GoalDelta.Met -> stringResource(Res.string.common__macros_goalmet)
}

@Composable
fun macroLabel(m: Metric): String = stringResource(
    when (m) {
        Metric.Calories -> Res.string.dashboard__entries_calorieslabel
        Metric.Protein -> Res.string.common__macros_protein
        Metric.Carbs -> Res.string.common__macros_carbs
        Metric.Fat -> Res.string.common__macros_fat
        Metric.Fiber -> Res.string.common__macros_fiber
        Metric.Sugar -> Res.string.common__macros_sugar
    },
)

/** The web's formatDay(d, 'short'): weekday, month and day in the active locale ("Fri, Dec 5"). */
@Composable
fun formatDayShort(d: LocalDate): String {
    val locale = currentLocaleTag()
    return remember(locale, d) { formatDateSkeleton(d, "EEEMMMd", locale) }
}

/** The web's formatDay(d): year, month and day ("Dec 5, 2026"). */
@Composable
fun formatDayLong(d: LocalDate): String {
    val locale = currentLocaleTag()
    return remember(locale, d) { formatDateSkeleton(d, "yMMMd", locale) }
}

private fun utcDay(ms: Long): LocalDate = Instant.fromEpochMilliseconds(ms).toLocalDateTime(TimeZone.UTC).date

/** Whether [day] lies within [min]..[max] (either open when null). */
fun daySelectable(day: LocalDate, min: LocalDate?, max: LocalDate?): Boolean =
    (min == null || day >= min) && (max == null || day <= max)

/**
 * The picker's opening day and year range. [initial] is clamped into
 * [min]..[max]: a plan goal whose target date has passed opens on [min], not
 * on a day the picker cannot select. The range always holds that day's year,
 * because Material 3's picker state refuses an opening day outside it (a goal
 * for Dec 31 opened in January crashed the Plan tab).
 */
fun dayPickerBounds(initial: LocalDate, min: LocalDate?, max: LocalDate?): Pair<LocalDate, IntRange> {
    var start = initial
    if (min != null && start < min) start = min
    if (max != null && start > max) start = max
    val first = min?.year ?: minOf(2000, start.year)
    val last = max?.year ?: (maxOf(start.year, first) + 10)
    return start to first..maxOf(first, last)
}

/**
 * The app's one date picker (Compose, so it follows the app's theme and dark
 * base): Today and Add food cap it at [max] (the server's today); the plan's
 * target date starts at [min] (the day after).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DayPickerDialog(initial: LocalDate, max: LocalDate?, onPick: (LocalDate) -> Unit, onDismiss: () -> Unit, min: LocalDate? = null) {
    val (start, years) = dayPickerBounds(initial, min, max)
    val state = rememberDatePickerState(
        initialSelectedDateMillis = start.atStartOfDayIn(TimeZone.UTC).toEpochMilliseconds(),
        yearRange = years,
        selectableDates = object : SelectableDates {
            override fun isSelectableDate(utcTimeMillis: Long) =
                daySelectable(utcDay(utcTimeMillis), min, max)
            override fun isSelectableYear(year: Int) = (min == null || year >= min.year) && (max == null || year <= max.year)
        },
    )
    DatePickerDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            StButton(
                stringResource(Res.string.common__ui_save),
                {
                    val ms = state.selectedDateMillis
                    if (ms != null) onPick(utcDay(ms)) else onDismiss()
                },
                modifier = Modifier.testTag("day-picker-ok"),
            )
        },
        dismissButton = { StButton(stringResource(Res.string.common__ui_cancel), onDismiss, variant = StButtonVariant.Ghost) },
    ) {
        DatePicker(state, modifier = Modifier.testTag("day-picker"))
    }
}
