package to.schauer.schautrack.ui.today

import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import kotlinx.datetime.isoDayNumber
import to.schauer.schautrack.data.minusDays
import to.schauer.schautrack.data.model.DayGoal
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.MeUser
import to.schauer.schautrack.data.plusDays
import kotlin.math.min
import kotlin.math.roundToInt

// The Timeline's week strip (web lib/weekGrid + lib/weekStrip): one week at a
// time, one ring per goal on each day, each filling toward its own goal.

/** How far back ‹ goes: one year of weeks (web MAX_WEEKS_BACK). */
const val MAX_WEEKS_BACK = 52

/** The week starts a person can pick (users.week_start, web WEEK_START_DAY); null is Automatic. */
val WEEK_START_DAY: Map<String, DayOfWeek> = linkedMapOf(
    "monday" to DayOfWeek.MONDAY, "sunday" to DayOfWeek.SUNDAY, "saturday" to DayOfWeek.SATURDAY,
)

/**
 * The column-0 weekday of every week the app draws (web resolveFirstDay): the
 * account's `week_start`, else the locale's first weekday ([firstWeekday]).
 */
fun resolveFirstDay(weekStart: String?, localeTag: String): DayOfWeek =
    weekStart?.let { WEEK_START_DAY[it] } ?: firstWeekday(localeTag)

/** A date that falls on [day] (the week of 2026-11-02, a Monday), for printing a weekday's name. */
fun dateOnWeekday(day: DayOfWeek): LocalDate = LocalDate(2026, 11, 2 + day.isoDayNumber - 1)

/** The first day of the calendar week holding [day], weeks starting on [first]. */
fun weekStartOf(day: LocalDate, first: DayOfWeek): LocalDate =
    day.minusDays((day.dayOfWeek.isoDayNumber - first.isoDayNumber + 7) % 7)

/** The week [offset] weeks from the one holding [today] (0 = this week, -1 = last week): seven dates. */
fun weekDates(today: LocalDate, first: DayOfWeek, offset: Int): List<LocalDate> {
    val start = weekStartOf(today, first).plusDays(offset * 7)
    return (0 until 7).map { start.plusDays(it) }
}

/** How many weeks [day]'s week lies from [today]'s: 0 the same week, -1 the one before. */
fun weekOffsetOf(day: LocalDate, today: LocalDate, first: DayOfWeek): Int =
    ((weekStartOf(day, first).toEpochDays() - weekStartOf(today, first).toEpochDays()) / 7).toInt()

/** A goal the person sets: which metric, its goal and its mode (`limit` or `target`). */
data class GoalSpec(val metric: String, val goal: Int, val mode: String)

/** The metric order of the rings, outermost first (the server's order). */
val GOAL_ORDER = listOf("calories", "protein", "carbs", "fat", "fiber", "sugar")

/**
 * The goals a person's rings are drawn for, outermost first: the list any of
 * their days carries (every day carries the same), else the calorie goal
 * alone, else none (web goalSpecs).
 */
fun goalSpecs(days: List<DayStat>, calorieGoal: Int?): List<GoalSpec> {
    val withGoals = days.firstOrNull { it.goals.isNotEmpty() }
    if (withGoals != null) return withGoals.goals.map { GoalSpec(it.metric, it.goal, it.mode) }
    return if (calorieGoal != null && calorieGoal > 0) listOf(GoalSpec("calories", calorieGoal, MeUser.DEFAULT_MODES.calories)) else emptyList()
}

/** How a ring is drawn: its own colour, or over a limit (amber dashed) or well over it (red). */
enum class RingState { Ok, Over, Danger }

/** One goal's ring on one day: [fraction] of the circle, 0 … 1. */
data class GoalRing(val metric: String, val fraction: Float, val state: RingState)

/**
 * One goal's ring (web goalRing): the day's total against the goal, capped at
 * a full ring, in the metric's colour. Past a limit it turns the over colour
 * and closes; a target keeps its colour, a full ring meaning met.
 */
fun goalRing(spec: GoalSpec, day: DayGoal?): GoalRing {
    val total = day?.total ?: 0
    val fraction = if (spec.goal > 0) (total.toFloat() / spec.goal).coerceIn(0f, 1f) else 0f
    val limit = spec.mode != "target"
    return when {
        limit && day?.status == "over_threshold" -> GoalRing(spec.metric, 1f, RingState.Danger)
        limit && day?.status == "over" -> GoalRing(spec.metric, 1f, RingState.Over)
        else -> GoalRing(spec.metric, fraction, RingState.Ok)
    }
}

/** A day has entries. */
fun DayStat.isLogged(): Boolean = entryCount > 0 || calories > 0

/** The day's rings, one per spec, outermost first; bare tracks when nothing was logged. */
fun goalRings(specs: List<GoalSpec>, day: DayStat?): List<GoalRing> =
    if (day == null || !day.isLogged()) specs.map { GoalRing(it.metric, 0f, RingState.Ok) }
    else specs.map { s -> goalRing(s, day.goals.firstOrNull { it.metric == s.metric }) }

/**
 * Ring [i] of [n] in the 40-unit day box (web ringGeometry): the rings share
 * the band between r = 18 and the 8.5 the date number needs; one ring is r 16,
 * stroke 4.
 */
fun ringGeometry(i: Int, n: Int): Pair<Float, Float> {
    val per = 9.5f / maxOf(n, 1)
    val width = min(4f, per * 0.75f)
    return (18f - per * i - width / 2f) to width
}

/** A week in numbers over its settled logged days (web weekSummary). */
data class WeekSummary(val avg: Int?, val onGoal: Int, val days: Int)

fun weekSummary(dates: List<LocalDate>, byDate: Map<String, DayStat>, today: LocalDate): WeekSummary {
    val settled = dates.filter { it < today }.mapNotNull { byDate[it.toString()] }.filter { it.isLogged() }
    if (settled.isEmpty()) return WeekSummary(null, 0, 0)
    return WeekSummary(
        avg = (settled.sumOf { it.calories }.toDouble() / settled.size).roundToInt(),
        onGoal = settled.count { it.status == "under" },
        days = settled.size,
    )
}

/** Which goal a detail-line part is and whether it passed its limit. */
data class GoalPart(val metric: String, val total: Int, val goal: Int, val over: RingState)

/**
 * The detail line's goals (web Timeline goalParts): macros first, then
 * calories, each with the day's total, flagged when past its limit.
 */
fun goalParts(specs: List<GoalSpec>, day: DayStat): List<GoalPart> {
    val ordered = specs.filter { it.metric != "calories" } + specs.filter { it.metric == "calories" }
    return ordered.map { s ->
        val g = day.goals.firstOrNull { it.metric == s.metric }
        val total = if (s.metric == "calories") day.calories else g?.total ?: 0
        val over = when {
            s.mode == "target" -> RingState.Ok
            g?.status == "over_threshold" -> RingState.Danger
            g?.status == "over" -> RingState.Over
            else -> RingState.Ok
        }
        GoalPart(s.metric, total, s.goal, over)
    }
}
