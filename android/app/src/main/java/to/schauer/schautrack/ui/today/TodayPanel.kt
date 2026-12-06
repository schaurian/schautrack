package to.schauer.schautrack.ui.today

import android.text.format.DateFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.R
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.MacroBar
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.Status
import to.schauer.schautrack.ui.design.StatusRing
import to.schauer.schautrack.ui.design.statusTextColor
import to.schauer.schautrack.ui.theme.LocalStColors
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * The summary card (web TodayPanel): the calorie ring with its delta line on
 * the left, one bar per enabled macro on the right. Deltas only on your own
 * day: on a linked day the goals are not the ones the totals are judged by.
 */
@Composable
internal fun TodayPanel(s: TodayState, onOpenSettings: () -> Unit) {
    val c = LocalStColors.current
    if (!s.caloriesEnabled && s.enabledMacros.isEmpty()) {
        StCard(Modifier.testTag("today-summary")) {
            Text(stringResource(R.string.dashboard__dashboard_nonutrientstracked), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            Text(
                stringResource(R.string.dashboard__dashboard_enabletrackinglink),
                Modifier.clickable(onClick = onOpenSettings),
                style = MaterialTheme.typography.bodyMedium.copy(textDecoration = TextDecoration.Underline), color = c.foreground,
            )
        }
        return
    }
    StCard(Modifier.testTag("today-summary")) {
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = if (s.enabledMacros.isEmpty()) Arrangement.Center else Arrangement.spacedBy(20.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (s.caloriesEnabled) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    StatusRing(
                        value = s.totalCalories, goal = s.calorieGoal, status = s.calorieStatus,
                        label = stringResource(R.string.dashboard__entries_calorieslabel), size = 112.dp,
                        macroColor = c.macro.kcal,
                    )
                    val delta = if (s.canEdit) goalDelta(s.totalCalories, s.calorieGoal, s.me.user.goalModes.calories) else null
                    if (delta != null) DeltaLine(delta, s.calorieStatus)
                }
            }
            if (s.enabledMacros.isNotEmpty()) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    for (m in s.enabledMacros) {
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
                }
            }
        }
    }
}

/** "480 left" / "+24 over" / "30 to go" / "Goal met", with the status icon and colour. */
@Composable
private fun DeltaLine(d: GoalDelta, status: Status, small: Boolean = false, tag: String = "calorie-delta") {
    val c = LocalStColors.current
    val color = statusTextColor(status, c)
    Row(Modifier.testTag(tag), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Icon(
            if (status == Status.Success) LucideIcons.Check else LucideIcons.TriangleAlert, null,
            tint = color, modifier = Modifier.size(if (small) 12.dp else 14.dp),
        )
        Text(
            deltaText(d),
            style = (if (small) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyMedium).copy(fontFeatureSettings = "tnum"),
            color = color,
        )
    }
}

@Composable
internal fun deltaText(d: GoalDelta): String = when (d) {
    is GoalDelta.Left -> stringResource(R.string.dashboard__today_left, d.amount.toString())
    is GoalDelta.Over -> stringResource(R.string.dashboard__today_over, d.amount.toString())
    is GoalDelta.ToGo -> stringResource(R.string.dashboard__today_togo, d.amount.toString())
    GoalDelta.Met -> stringResource(R.string.common__macros_goalmet)
}

@Composable
internal fun macroLabel(m: Metric): String = stringResource(
    when (m) {
        Metric.Calories -> R.string.dashboard__entries_calorieslabel
        Metric.Protein -> R.string.common__macros_protein
        Metric.Carbs -> R.string.common__macros_carbs
        Metric.Fat -> R.string.common__macros_fat
        Metric.Fiber -> R.string.common__macros_fiber
        Metric.Sugar -> R.string.common__macros_sugar
    },
)

/** The web's formatDay(d, 'short'): weekday, month and day in the active locale ("Fri, Dec 5"). */
@Composable
internal fun formatDayShort(d: LocalDate): String {
    val locale = LocalConfiguration.current.locales[0]
    val f = remember(locale) { DateTimeFormatter.ofPattern(DateFormat.getBestDateTimePattern(locale, "EEEMMMd"), locale) }
    return f.format(d)
}

/** The web's formatDay(d): year, month and day ("Dec 5, 2026"). */
@Composable
internal fun formatDayLong(d: LocalDate): String {
    val locale = LocalConfiguration.current.locales[0]
    val f = remember(locale) { DateTimeFormatter.ofPattern(DateFormat.getBestDateTimePattern(locale, "yMMMd"), locale) }
    return f.format(d)
}

/** A date picker that cannot go past [max] (the server's today). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun DayPickerDialog(initial: LocalDate, max: LocalDate, onPick: (LocalDate) -> Unit, onDismiss: () -> Unit) {
    val maxMillis = max.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
    val state = rememberDatePickerState(
        initialSelectedDateMillis = initial.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(),
        yearRange = 2000..max.year,
        selectableDates = object : SelectableDates {
            override fun isSelectableDate(utcTimeMillis: Long) = utcTimeMillis <= maxMillis
            override fun isSelectableYear(year: Int) = year <= max.year
        },
    )
    DatePickerDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            StButton(
                stringResource(R.string.common__ui_save),
                {
                    val ms = state.selectedDateMillis
                    if (ms != null) onPick(Instant.ofEpochMilli(ms).atZone(ZoneOffset.UTC).toLocalDate()) else onDismiss()
                },
                modifier = Modifier.testTag("day-picker-ok"),
            )
        },
        dismissButton = { StButton(stringResource(R.string.common__ui_cancel), onDismiss, variant = StButtonVariant.Ghost) },
    ) {
        DatePicker(state, modifier = Modifier.testTag("day-picker"))
    }
}
