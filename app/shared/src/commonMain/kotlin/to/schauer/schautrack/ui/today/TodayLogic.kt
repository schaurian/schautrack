package to.schauer.schautrack.ui.today

import kotlin.time.Instant
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.toLocalDateTime
import to.schauer.schautrack.data.daysBetween
import to.schauer.schautrack.data.isAfter
import to.schauer.schautrack.data.minusDays
import to.schauer.schautrack.data.parseInstantOrNull
import to.schauer.schautrack.data.plusDays
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.ui.addfood.AmountField
import to.schauer.schautrack.ui.addfood.FieldCheck
import to.schauer.schautrack.ui.addfood.checkAmount
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.Status
import kotlinx.datetime.LocalDate

/** The web's MAX_BODY_FAT_PCT (lib/bodyFat.ts). */
const val MAX_BODY_FAT_PCT = 75.0

/** The timeline presets (web RANGE_PRESETS) and the default one. */
val RANGE_PRESETS = listOf(7, 14, 30, 60, 120)
const val DEFAULT_RANGE = 14

/** `/days` accepts at most this many days per request. */
const val MAX_RANGE_DAYS = 400

/**
 * The web's computeMacroStatus (lib/macros.ts) as a [Status]. Red (danger)
 * means over a limit by more than [threshold] percent and nothing else: a limit
 * exceeded within it, or a missed target, is a warning. A day that is not over
 * ([dayOver] false) is coloured only once its outcome is settled — a limit
 * already exceeded, a target already met; until then it is [Status.None]
 * (neutral, drawn in the macro's own colour). No goal → none.
 */
fun macroStatus(total: Int, goal: Int?, mode: String, threshold: Int, dayOver: Boolean = true): Status {
    if (goal == null || goal == 0) return Status.None
    if (mode == "target") {
        if (total >= goal) return Status.Success
        return if (dayOver) Status.Warning else Status.None
    }
    if (total <= goal) return if (dayOver) Status.Success else Status.None
    val over = total - goal
    return if (over.toLong() * 100 > goal.toLong() * threshold) Status.Danger else Status.Warning
}

/** The web's goalDelta (lib/goalFeedback.ts): how far from the goal, not how it is judged. */
sealed interface GoalDelta {
    data class Left(val amount: Int) : GoalDelta
    data class Over(val amount: Int) : GoalDelta
    data class ToGo(val amount: Int) : GoalDelta
    data object Met : GoalDelta
}

fun goalDelta(total: Int, goal: Int?, mode: String): GoalDelta? {
    if (goal == null || goal <= 0) return null
    if (total > goal) return GoalDelta.Over(total - goal)
    if (mode == "target") return if (total == goal) GoalDelta.Met else GoalDelta.ToGo(goal - total)
    return GoalDelta.Left(goal - total)
}

/** A linked user's day as judged by the server (`/days`), for the ring where their goal modes are unknown. */
fun dayStatusToStatus(s: DotStatus): Status = when (s) {
    DotStatus.Under -> Status.Success
    DotStatus.Over -> Status.Warning
    DotStatus.OverThreshold -> Status.Danger
    DotStatus.Pending, DotStatus.Zero, DotStatus.None -> Status.None
}

/** The goal prompt on Today (web shouldShowGoalPrompt): own view, calories tracked, no goal yet. */
fun shouldShowGoalPrompt(canEdit: Boolean, caloriesEnabled: Boolean, calorieGoal: Int?): Boolean =
    canEdit && caloriesEnabled && !(calorieGoal != null && calorieGoal > 0)

/**
 * The timeline's span: the last [preset] days up to [today], or a custom
 * [from]..[to] clamped to today and to [MAX_RANGE_DAYS] (keeping the end).
 */
fun rangeDates(today: LocalDate, preset: Int?, from: LocalDate?, to: LocalDate?): Pair<LocalDate, LocalDate> {
    if (preset != null || from == null || to == null) {
        val n = (preset ?: DEFAULT_RANGE).coerceIn(1, MAX_RANGE_DAYS)
        return today.minusDays((n - 1).toLong()) to today
    }
    var end = if (to.isAfter(today)) today else to
    var start = if (from.isAfter(end)) end else from
    if (daysBetween(start, end) >= MAX_RANGE_DAYS) {
        start = end.minusDays((MAX_RANGE_DAYS - 1).toLong())
    }
    return start to end
}

/** Parses a typed decimal ("72,5" or "72.5"); null when blank or not a number. */
fun parseDecimal(raw: String): Double? {
    val t = raw.trim().replace(',', '.')
    if (t.isEmpty()) return null
    return t.toDoubleOrNull()?.takeIf { it.isFinite() }
}

/** How a weight save treats body fat, from what the sheet started with and what was typed. */
sealed interface BodyFatEdit {
    /** Send no `body_fat` key: the stored reading stays as it is. */
    data object Leave : BodyFatEdit
    data class Set(val pct: Double) : BodyFatEdit
    /** Send `body_fat: null`: the stored reading is removed. */
    data object Clear : BodyFatEdit
    data object Invalid : BodyFatEdit
}

/**
 * Three states: an unchanged field leaves the reading alone, a blanked field
 * clears a stored one, and a new number sets it (0 < x ≤ [MAX_BODY_FAT_PCT]).
 */
fun bodyFatEdit(stored: Double?, typed: String): BodyFatEdit {
    val trimmed = typed.trim()
    if (trimmed.isEmpty()) return if (stored != null) BodyFatEdit.Clear else BodyFatEdit.Leave
    val v = parseDecimal(trimmed) ?: return BodyFatEdit.Invalid
    if (v <= 0.0 || v > MAX_BODY_FAT_PCT) return BodyFatEdit.Invalid
    if (stored != null && v == stored) return BodyFatEdit.Leave
    return BodyFatEdit.Set(v)
}

fun BodyFatEdit.toOptional(): Optional<Double> = when (this) {
    is BodyFatEdit.Set -> Optional.Value(pct)
    BodyFatEdit.Clear -> Optional.Value(null)
    else -> Optional.Absent
}

/** The create body that brings a deleted [e] back: same day, name, calories and macros. */
fun restoreBody(e: Entry): EntryCreate = EntryCreate(
    calories = Optional.Value(e.calories),
    name = e.name?.let { Optional.Value(it) } ?: Optional.Absent,
    date = Optional.Value(e.date),
    protein = e.macros.protein?.let { Optional.Value(it) } ?: Optional.Absent,
    carbs = e.macros.carbs?.let { Optional.Value(it) } ?: Optional.Absent,
    fat = e.macros.fat?.let { Optional.Value(it) } ?: Optional.Absent,
    fiber = e.macros.fiber?.let { Optional.Value(it) } ?: Optional.Absent,
    sugar = e.macros.sugar?.let { Optional.Value(it) } ?: Optional.Absent,
)

/** Time until just after the next midnight in [zone], when the user's day rolls over. */
fun untilNextMidnight(now: kotlin.time.Instant, zone: kotlinx.datetime.TimeZone): kotlin.time.Duration {
    val next = now.toLocalDateTime(zone).date.plusDays(1).atStartOfDayIn(zone)
    return (next - now) + kotlin.time.Duration.parse("1s")
}

/** What the entry edit sheet saves: calories (null = leave as is) and each macro (null = cleared). */
data class EntryEditValues(val calories: Int?, val macros: Map<Metric, Int?>)

/**
 * The web's parseInlineEdit for the edit sheet: calories take ±9999 and an
 * expression ("2*150", "-300"); a macro takes 0..999. Blank calories leave
 * the value as is; a blank macro clears it. Returns each field's error, or
 * the values when every field is valid.
 */
fun checkEntryEdit(
    kcal: String,
    macros: Map<Metric, String>,
    editCalories: Boolean,
    decimalComma: Boolean = false,
): Pair<EntryEditValues?, Map<String, FieldCheck>> {
    val errors = mutableMapOf<String, FieldCheck>()
    var calories: Int? = null
    if (editCalories) {
        when (val r = checkAmount(AmountField.Calories, kcal, decimalComma = decimalComma)) {
            is FieldCheck.Ok -> calories = r.total
            else -> errors[Metric.Calories.key] = r
        }
    }
    val values = macros.mapValues { (m, raw) ->
        when (val r = checkAmount(AmountField.Macro, raw, decimalComma = decimalComma)) {
            is FieldCheck.Ok -> r.total
            else -> { errors[m.key] = r; null }
        }
    }
    return (if (errors.isEmpty()) EntryEditValues(calories, values) else null) to errors
}

/** An entry's kcal as the web shows it (`entry.amount || '–'`): negatives too, only zero is a dash. */
fun entryKcalText(calories: Int): String = if (calories != 0) calories.toString() else "–"

/**
 * A day's entries in the web's order: newest logged time first
 * (entries_helpers.go, `ORDER BY created_at DESC`), the higher id first on a
 * tie. v1 lists by (date, id), which is insertion order, so a breakfast
 * backdated to 08:00 in the evening would otherwise sit on top.
 */
fun List<Entry>.inLoggedOrder(): List<Entry> =
    sortedWith(compareByDescending<Entry> { loggedAt(it.createdAt) }.thenByDescending { it.id })

private fun loggedAt(raw: String): kotlin.time.Instant =
    parseInstantOrNull(raw) ?: kotlin.time.Instant.fromEpochMilliseconds(0)
