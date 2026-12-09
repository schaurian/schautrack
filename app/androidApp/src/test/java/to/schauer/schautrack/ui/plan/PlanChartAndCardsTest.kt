package to.schauer.schautrack.ui.plan

import to.schauer.schautrack.data.toEpochDay
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.model.CurvePoint
import to.schauer.schautrack.data.model.HealthyRange
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanComputed
import to.schauer.schautrack.data.model.SeriesPoint
import to.schauer.schautrack.data.model.WeightGoal
import to.schauer.schautrack.fakes.fakeMe
import kotlinx.datetime.LocalDate

class PlanChartAndCardsTest {
    private val today = LocalDate.parse("2026-12-06")

    @Test
    fun `fewer than two weigh-ins draw nothing`() {
        assertNull(planChartData(Plan(series = listOf(SeriesPoint("2026-12-01", 80.0))), today))
    }

    @Test
    fun `the plan curve starts today in weeks and body fat keeps its own scale`() {
        val plan = Plan(
            series = listOf(SeriesPoint("2026-11-29", 82.0, 25.0), SeriesPoint("2026-12-06", 81.0, 24.5)),
            goal = WeightGoal(1, startWeight = 82.0, targetWeight = 75.0, paceMode = "rate"),
            computed = PlanComputed(planCurve = listOf(CurvePoint(0, 81.0), CurvePoint(4, 79.0))),
        )
        val d = planChartData(plan, today)!!
        val t0 = today.toEpochDay().toFloat()
        assertEquals(listOf(t0 to 81f, t0 + 28f to 79f), d.plan)
        assertEquals(75f, d.target!!, 0f)
        assertTrue(d.yRange.start < 75f && d.yRange.endInclusive > 82f)
        // Design review r1 #9: body fat is plotted in %, in its own chart, not mapped into kg.
        assertEquals(listOf(25f, 24.5f), d.bodyFat.map { it.second })
        assertTrue(d.bodyFat.all { it.second in d.fatRange!! })
        assertEquals(t0, d.today!!, 0f)
        assertEquals(t0 + 28f, d.xRange.endInclusive, 0f)
    }

    // Review round 1 (row 30): the web's round ticks, the body-fat % ticks and the healthy-range band.
    @Test
    fun `round weight ticks, a readable body-fat axis and the clamped healthy band`() {
        val plan = Plan(
            series = listOf(SeriesPoint("2026-11-29", 82.0, 25.0), SeriesPoint("2026-12-06", 81.0, 24.5)),
            goal = WeightGoal(1, startWeight = 82.0, targetWeight = 75.0, paceMode = "rate"),
            healthyRange = HealthyRange(60.0, 78.5),
        )
        val d = planChartData(plan, today)!!
        assertEquals(listOf(76f, 78f, 80f, 82f), d.yTicks)
        assertEquals(listOf(22f, 24f, 26f), d.fatTicks)
        assertTrue(d.fatTicks.all { it in d.fatRange!! })
        assertEquals(d.yRange.start..78.5f, d.band)
        assertEquals(today.toEpochDay().toFloat() to 81f, d.last)

        // A healthy range entirely below the plotted weights is dropped (and so is its legend entry).
        assertNull(planChartData(plan.copy(healthyRange = HealthyRange(50.0, 70.0)), today)!!.band)
    }

    // Design review r1 #9 and #20: amber for the wrong way; the goal line only when it differs.
    @Test
    fun `wrong direction is amber and an equal calorie goal is not repeated`() {
        assertEquals(PlanStatus.Warning, TREND_STATUS["wrong_direction"])
        assertNull(currentGoalBesideBudget(2000, 2000))
        assertEquals(2300, currentGoalBesideBudget(2300, 2000))
        assertNull(currentGoalBesideBudget(null, 2000))
    }

    // Design review r1 #9: the plan line stops on the target, on the day it gets there.
    @Test
    fun `the plan line ends on the target and so does the axis`() {
        val plan = Plan(
            series = listOf(SeriesPoint("2026-11-29", 74.0), SeriesPoint("2026-12-06", 73.2)),
            goal = WeightGoal(1, startWeight = 73.2, targetWeight = 75.0, paceMode = "rate"),
            computed = PlanComputed(planCurve = listOf(CurvePoint(0, 73.2), CurvePoint(1, 73.7), CurvePoint(2, 74.2), CurvePoint(3, 74.7), CurvePoint(4, 75.4))),
        )
        val d = planChartData(plan, today)!!
        val t0 = today.toEpochDay().toFloat()
        assertEquals(75f, d.plan.last().second, 0f)
        assertTrue(d.plan.all { it.second <= 75f })
        val crossing = t0 + 21f + 0.3f / 0.7f * 7f
        assertEquals(crossing, d.plan.last().first, 0.01f)
        assertEquals(crossing, d.xRange.endInclusive, 0.01f)
        // Losing: same rule from above; 78 is two thirds of the way from 79 to 77.5.
        val loss = clampPlanToTarget(listOf(0f to 80f, 7f to 79f, 14f to 77.5f), 78f)
        assertEquals(listOf(0f to 80f, 7f to 79f), loss.dropLast(1))
        assertEquals(7f + 7f * 2f / 3f, loss.last().first, 0.001f)
        assertEquals(78f, loss.last().second, 0f)
    }

    @Test
    fun `number formatting drops trailing zeros`() {
        assertEquals("165", plainNumber(165.0))
        assertEquals("74.8", plainNumber(74.8))
        assertEquals(72.5, parsePositive("72,5")!!, 0.0)
        assertNull(parsePositive("0"))
        assertNull(parsePositive("x"))
    }

    @Test
    fun `the goal prompt shows only without a calorie goal and until dismissed`() {
        val me = fakeMe()
        assertFalse(shouldShowGoalPrompt(me, dismissed = false))
        val none = me.copy(user = me.user.copy(dailyGoal = null, goals = me.user.goals.copy(calories = null)))
        assertTrue(shouldShowGoalPrompt(none, dismissed = false))
        assertFalse(shouldShowGoalPrompt(none, dismissed = true))
        assertEquals("schautrack.goalPromptDismissed.7", goalPromptDismissKey(7))
    }
}
