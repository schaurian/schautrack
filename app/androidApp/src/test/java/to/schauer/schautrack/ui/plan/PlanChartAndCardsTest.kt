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
    fun `the plan curve starts today in weeks, the target and body fat sit inside the weight band`() {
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
        assertEquals(2, d.bodyFat.size)
        assertTrue(d.bodyFat.all { it.second in d.yRange })
        assertEquals(t0, d.today!!, 0f)
        assertEquals(t0 + 28f, d.xRange.endInclusive, 0f)
    }

    // Review round 1 (row 30): the web's round ticks, its body-fat % axis and the healthy-range band.
    @Test
    fun `round weight ticks, a readable body-fat axis and the clamped healthy band`() {
        val plan = Plan(
            series = listOf(SeriesPoint("2026-11-29", 82.0, 25.0), SeriesPoint("2026-12-06", 81.0, 24.5)),
            goal = WeightGoal(1, startWeight = 82.0, targetWeight = 75.0, paceMode = "rate"),
            healthyRange = HealthyRange(60.0, 78.5),
        )
        val d = planChartData(plan, today)!!
        assertEquals(listOf(76f, 78f, 80f, 82f), d.yTicks)
        assertEquals(listOf(22f, 24f, 26f), d.fatTicks.map { it.second })
        assertTrue(d.fatTicks.all { it.first in d.yRange })
        // A body-fat point sits where its % reads on the right axis: 25 % between the 24 and 26 ticks.
        val y24 = d.fatTicks[1].first
        val y26 = d.fatTicks[2].first
        assertEquals((y24 + y26) / 2, d.bodyFat.first().second, 0.01f)
        assertEquals(d.yRange.start..78.5f, d.band)
        assertEquals(today.toEpochDay().toFloat() to 81f, d.last)

        // A healthy range entirely below the plotted weights is dropped (and so is its legend entry).
        assertNull(planChartData(plan.copy(healthyRange = HealthyRange(50.0, 70.0)), today)!!.band)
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
