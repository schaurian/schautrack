package to.schauer.schautrack.ui.today

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.model.DotReason
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.addfood.FieldCheck

/** Review round 1: the edit sheet takes what the web's parseInlineEdit takes, and the row shows negatives. */
class EntryEditTest {
    @Test
    fun `calories accept negatives and expressions within plus-minus 9999`() {
        val (v, errors) = checkEntryEdit("-2*150", mapOf(Metric.Protein to "12,5", Metric.Carbs to ""), editCalories = true, decimalComma = true)
        assertTrue(errors.toString(), errors.isEmpty())
        assertEquals(-300, v!!.calories)
        assertEquals(mapOf(Metric.Protein to 13, Metric.Carbs to null), v.macros)

        assertEquals(-9999, checkEntryEdit("-9999", emptyMap(), true).first!!.calories)
        assertEquals(FieldCheck.Range(-9999, 9999), checkEntryEdit("-10000", emptyMap(), true).second[Metric.Calories.key])
        assertEquals(FieldCheck.Invalid, checkEntryEdit("abc", emptyMap(), true).second[Metric.Calories.key])
    }

    @Test
    fun `a negative stored value does not block saving a name change`() {
        // The sheet starts from the stored -300; only the name changes.
        val (v, errors) = checkEntryEdit("-300", emptyMap(), editCalories = true)
        assertTrue(errors.isEmpty())
        assertEquals(-300, v!!.calories)
    }

    @Test
    fun `macros take 0 to 999 and blank clears`() {
        assertEquals(FieldCheck.Range(0, 999), checkEntryEdit("", mapOf(Metric.Fat to "1000"), true).second[Metric.Fat.key])
        assertEquals(FieldCheck.Range(0, 999), checkEntryEdit("", mapOf(Metric.Fat to "-1"), true).second[Metric.Fat.key])
        val (v, _) = checkEntryEdit("", mapOf(Metric.Fat to "999"), editCalories = false)
        assertNull(v!!.calories)
        assertEquals(999, v.macros[Metric.Fat])
    }

    @Test
    fun `the row shows negative calories and a dash only for zero`() {
        assertEquals("-300", entryKcalText(-300))
        assertEquals("450", entryKcalText(450))
        assertEquals("–", entryKcalText(0))
    }

    // Review round 1 (row 12): the day dot's label names the metric and how far it missed.
    @Test
    fun `day dot reason is the direction and the rounded percentage`() {
        assertEquals(DotReasonText("calories", over = true, pct = 15), dotReason(DotReason("calories", total = 2300, goal = 2000, mode = "limit")))
        assertEquals(DotReasonText("protein", over = false, pct = 33), dotReason(DotReason("protein", total = 100, goal = 150, mode = "target")))
        assertNull(dotReason(DotReason("fat", total = 10, goal = 0, mode = "limit")))
    }
}
