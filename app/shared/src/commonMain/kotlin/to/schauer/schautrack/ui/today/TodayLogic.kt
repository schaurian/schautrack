package to.schauer.schautrack.ui.today

import kotlin.time.Instant
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.toLocalDateTime
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.parseInstantOrNull
import to.schauer.schautrack.data.plusDays
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.TodaySectionSetting
import to.schauer.schautrack.ui.addfood.AmountField
import to.schauer.schautrack.ui.addfood.FieldCheck
import to.schauer.schautrack.ui.addfood.checkAmount
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.Status
import kotlinx.datetime.LocalDate

/**
 * The Today sections by stable id, as the web's todaySections.ts: one ordered
 * list drives the screen. [Weight] is one group, the day's weight card with
 * the weight goal (PlanCard) right under it.
 */
enum class TodaySection(val id: String) {
    Nutrition("nutrition"),
    Entries("entries"),
    Todos("todos"),
    Weight("weight"),
    Notes("notes"),
    Timeline("timeline"),
}

/** Top to bottom, the order the web uses on a phone (DEFAULT_TODAY_SECTIONS). */
val DEFAULT_TODAY_SECTIONS: List<TodaySection> = listOf(
    TodaySection.Nutrition, TodaySection.Entries, TodaySection.Todos,
    TodaySection.Weight, TodaySection.Notes, TodaySection.Timeline,
)

/** A Today section by its id; null for one this app does not know (a newer server's). */
fun todaySectionOf(id: String): TodaySection? = TodaySection.entries.firstOrNull { it.id == id }

/**
 * The account's Today setting as the screen and Settings use it: [list] (`me.user.today_sections`,
 * already complete and ordered by the server) with unknown and repeated ids dropped, entries
 * always shown, and any section the list lacks appended, shown; the default order, all shown,
 * when there is no list (an older server). The web's resolveTodaySections.
 */
fun resolveTodaySections(list: List<TodaySectionSetting>?): List<Pair<TodaySection, Boolean>> {
    if (list.isNullOrEmpty()) return DEFAULT_TODAY_SECTIONS.map { it to true }
    val out = mutableListOf<Pair<TodaySection, Boolean>>()
    for (row in list) {
        val section = todaySectionOf(row.id) ?: continue
        if (out.any { it.first == section }) continue
        out += section to (section == TodaySection.Entries || row.visible)
    }
    for (section in DEFAULT_TODAY_SECTIONS) if (out.none { it.first == section }) out += section to true
    return out
}

/**
 * The sections Today renders, in the account's order. Your own day leaves hidden ones out. A
 * friend's day keeps your order, and your choice for nutrition, weight and the timeline; todos
 * and notes there are up to the friend's shares (their switch is whether YOU use them), as
 * before this setting. The web's todayOrder.
 */
fun todayOrder(list: List<TodaySectionSetting>?, ownDay: Boolean): List<TodaySection> =
    resolveTodaySections(list)
        .filter { (section, visible) -> visible || (!ownDay && (section == TodaySection.Todos || section == TodaySection.Notes)) }
        .map { it.first }

/** The web's MAX_BODY_FAT_PCT (lib/bodyFat.ts). */
const val MAX_BODY_FAT_PCT = 75.0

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

/**
 * The create body that brings a deleted [e] back: same day, name, calories and macros. `restore`
 * keeps the calories as they were: under auto-calc a plain create recomputes them from the macros.
 */
fun restoreBody(e: Entry): EntryCreate = EntryCreate(
    restore = Optional.Value(true),
    calories = Optional.Value(e.calories),
    name = e.name?.let { Optional.Value(it) } ?: Optional.Absent,
    date = Optional.Value(e.date),
    protein = e.macros.protein?.let { Optional.Value(it) } ?: Optional.Absent,
    carbs = e.macros.carbs?.let { Optional.Value(it) } ?: Optional.Absent,
    fat = e.macros.fat?.let { Optional.Value(it) } ?: Optional.Absent,
    fiber = e.macros.fiber?.let { Optional.Value(it) } ?: Optional.Absent,
    sugar = e.macros.sugar?.let { Optional.Value(it) } ?: Optional.Absent,
)

/**
 * A server older than the `restore` field refuses it as an unknown field (400). Undo then retries
 * without it: the entry comes back, with calories recomputed as before, rather than not at all.
 */
fun refusedRestoreField(e: ApiException): Boolean = e.status == 400 && e.message?.contains("\"restore\"") == true

/** Time until just after the next midnight in [zone], when the user's day rolls over. */
fun untilNextMidnight(now: kotlin.time.Instant, zone: kotlinx.datetime.TimeZone): kotlin.time.Duration {
    val next = now.toLocalDateTime(zone).date.plusDays(1).atStartOfDayIn(zone)
    return (next - now) + kotlin.time.Duration.parse("1s")
}

/** What the entry edit sheet saves: calories (null = leave as is) and each macro (null = cleared). */
data class EntryEditValues(val calories: Int?, val macros: Map<Metric, Int?>)

/**
 * Whether the edit sheet offers [e]'s calories (the web's kcalEditable, #896/#899):
 * always without auto-calc; under auto-calc only while the entry has no protein,
 * carbs or fat once saved, because the server computes the calories of an entry
 * with them and refuses a value set by hand. Zero counts as none; fiber and sugar
 * do not count. [macros] is the sheet's text per enabled macro: a field's current
 * value wins over the stored one, so adding protein in the same edit hides the
 * calories instead of sending a PATCH the server refuses. A field that does not
 * parse yet keeps the stored value.
 */
fun entryCaloriesEditable(
    e: Entry,
    caloriesEnabled: Boolean,
    autoCalc: Boolean,
    macros: Map<Metric, String> = emptyMap(),
    decimalComma: Boolean = false,
): Boolean {
    if (!caloriesEnabled) return false
    if (!autoCalc) return true
    fun after(m: Metric, stored: Int?): Int? {
        val raw = macros[m] ?: return stored
        return when (val r = checkAmount(AmountField.Macro, raw, decimalComma = decimalComma)) {
            is FieldCheck.Ok -> r.total
            else -> stored
        }
    }
    val energy = listOf(
        after(Metric.Protein, e.macros.protein),
        after(Metric.Carbs, e.macros.carbs),
        after(Metric.Fat, e.macros.fat),
    )
    return energy.all { (it ?: 0) == 0 }
}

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
