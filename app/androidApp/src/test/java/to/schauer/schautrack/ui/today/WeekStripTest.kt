package to.schauer.schautrack.ui.today

import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.model.DayGoal
import to.schauer.schautrack.data.model.DayStat

/**
 * The Timeline's week strip (web lib/weekGrid, lib/weekStrip): one week at a
 * time and one ring per goal, each filling toward its own goal; a limit passed
 * turns the over colour, a target never does.
 */
class WeekStripTest {
    private fun d(day: Int) = LocalDate(2026, 12, day)

    // 2026-12-11 is a Friday.
    @Test
    fun `a week runs from the locale's first weekday, offsets step whole weeks`() {
        assertEquals((7..13).map(::d), weekDates(d(11), DayOfWeek.MONDAY, 0))
        assertEquals((6..12).map(::d), weekDates(d(11), DayOfWeek.SUNDAY, 0))
        assertEquals(listOf(LocalDate(2026, 11, 30)) + (1..6).map(::d), weekDates(d(11), DayOfWeek.MONDAY, -1))
        assertEquals(0, weekOffsetOf(d(7), d(11), DayOfWeek.MONDAY))
        assertEquals(-1, weekOffsetOf(d(6), d(11), DayOfWeek.MONDAY))
        assertEquals(0, weekOffsetOf(d(6), d(11), DayOfWeek.SUNDAY))
    }

    @Test
    fun `the account's week start wins over the locale`() {
        assertEquals(DayOfWeek.MONDAY, resolveFirstDay("monday", "en-US"))
        assertEquals(DayOfWeek.SUNDAY, resolveFirstDay("sunday", "de-DE"))
        assertEquals(DayOfWeek.SATURDAY, resolveFirstDay("saturday", "de-DE"))
        assertEquals(DayOfWeek.SATURDAY, resolveFirstDay("saturday", "en-US"))
    }

    @Test
    fun `no week start (Automatic) or an unknown one falls back to the locale`() {
        assertEquals(DayOfWeek.SUNDAY, resolveFirstDay(null, "en-US"))
        assertEquals(DayOfWeek.MONDAY, resolveFirstDay(null, "de-DE"))
        assertEquals(DayOfWeek.MONDAY, resolveFirstDay("friday", "en-GB"))
    }

    @Test
    fun `a Saturday week start lays the strip out Saturday to Friday`() {
        // 2026-12-05 is a Saturday, 2026-12-11 (today here) a Friday.
        val week = weekDates(d(11), resolveFirstDay("saturday", "de-DE"), 0)
        assertEquals((5..11).map(::d), week)
        assertEquals(DayOfWeek.SATURDAY, week.first().dayOfWeek)
        assertEquals((12..18).map(::d), weekDates(d(12), resolveFirstDay("saturday", "de-DE"), 0))
    }

    @Test
    fun `the first weekday follows the region`() {
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("en-US"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("en-GB"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("de"))
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("pt_BR"))
    }

    // Backlog 16: "Automatic" with a region-less language gave Monday; the web maximizes the tag (en → en-US).
    @Test
    fun `a tag without a region takes its language's likely region, as the web's maximize does`() {
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("en"))
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("pt"))
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("en-Latn"))
        for (tag in listOf("de", "es", "fr", "it", "nl", "pl")) assertEquals(tag, DayOfWeek.MONDAY, firstWeekday(tag))
        // An explicit region still wins over the language's likely one.
        assertEquals(DayOfWeek.MONDAY, firstWeekday("pt-AO"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("es-419"))
    }

    private val goals = listOf(
        DayGoal("calories", 1930, 2200, "limit", "under"),
        DayGoal("protein", 142, 150, "target", "over"),
        DayGoal("fat", 75, 70, "limit", "over"),
    )
    private val day = DayStat("2026-12-10", calories = 1930, entryCount = 3, status = "over", goals = goals)

    @Test
    fun `rings follow the goals any day carries, else the calorie goal, else none`() {
        assertEquals(
            listOf(GoalSpec("calories", 2200, "limit"), GoalSpec("protein", 150, "target"), GoalSpec("fat", 70, "limit")),
            goalSpecs(listOf(DayStat("2026-12-09"), day), 2200),
        )
        assertEquals(listOf(GoalSpec("calories", 2000, "limit")), goalSpecs(listOf(DayStat("2026-12-09")), 2000))
        assertEquals(emptyList<GoalSpec>(), goalSpecs(emptyList(), null))
    }

    @Test
    fun `each ring fills toward its own goal, a passed limit turns over, a missed target does not`() {
        val rings = goalRings(goalSpecs(listOf(day), 2200), day)
        assertEquals(listOf("calories", "protein", "fat"), rings.map { it.metric })
        assertEquals(1930f / 2200f, rings[0].fraction, 0.001f)
        assertEquals(RingState.Ok, rings[0].state)
        assertEquals(142f / 150f, rings[1].fraction, 0.001f)
        assertEquals("a missed target keeps its own colour", RingState.Ok, rings[1].state)
        assertEquals(GoalRing("fat", 1f, RingState.Over), rings[2])
        assertEquals(RingState.Danger, goalRing(GoalSpec("fat", 70, "limit"), DayGoal("fat", 99, 70, "limit", "over_threshold")).state)
        assertEquals("a met target is a full ring", 1f, goalRing(GoalSpec("protein", 150, "target"), DayGoal("protein", 180, 150, "target", "under")).fraction)
    }

    @Test
    fun `an empty day draws bare tracks`() {
        val empty = DayStat("2026-12-09", goals = goals.map { it.copy(total = 0, status = "zero") })
        assertTrue(goalRings(goalSpecs(listOf(day), 2200), empty).all { it.fraction == 0f })
    }

    @Test
    fun `one ring is the old single ring and six fit around the number`() {
        assertEquals(16f to 4f, ringGeometry(0, 1))
        val six = (0 until 6).map { ringGeometry(it, 6) }
        assertEquals(18f, six[0].first + six[0].second / 2, 0.001f)
        assertTrue(six[5].first - six[5].second / 2 >= 8.5f)
        for (i in 1 until 6) assertTrue(six[i - 1].first - six[i - 1].second / 2 > six[i].first + six[i].second / 2)
    }

    @Test
    fun `the detail line lists macros first, then calories, the passed limit flagged`() {
        assertEquals(
            listOf(GoalPart("protein", 142, 150, RingState.Ok), GoalPart("fat", 75, 70, RingState.Over), GoalPart("calories", 1930, 2200, RingState.Ok)),
            goalParts(goalSpecs(listOf(day), 2200), day),
        )
    }

    @Test
    fun `the summary counts settled logged days and their verdicts`() {
        val byDate = mapOf(
            "2026-12-07" to DayStat("2026-12-07", calories = 1980, entryCount = 2, status = "under"),
            "2026-12-08" to DayStat("2026-12-08", calories = 2105, entryCount = 2, status = "over"),
            "2026-12-09" to DayStat("2026-12-09", status = "zero"),
            "2026-12-11" to DayStat("2026-12-11", calories = 1240, entryCount = 1, status = "pending"),
        )
        assertEquals(WeekSummary(2043, 1, 2), weekSummary((7..13).map(::d), byDate, d(11)))
        assertEquals(WeekSummary(null, 0, 0), weekSummary((7..13).map(::d), byDate, d(7)))
    }
}
