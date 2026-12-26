package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.model.EstimateItem
import to.schauer.schautrack.data.model.Metric

/** The review step's arithmetic, as the web's lib/aiItems.ts. */
class AiItemsTest {
    private val egg = EstimateItem("Egg", 100.0, 155.0, mapOf(Metric.Protein to 13.0, Metric.Fat to 11.0))

    @Test
    fun `an item scales with its grams`() {
        val s = scaleItem(egg, 150.0)
        assertEquals(232.5, s.calories, 1e-9)
        assertEquals(19.5, s.macros.getValue(Metric.Protein), 1e-9)
    }

    @Test
    fun `an item without a weight keeps its numbers`() {
        assertEquals(80.0, scaleItem(EstimateItem("Coffee", 0.0, 80.0, emptyMap()), 250.0).calories, 1e-9)
        assertEquals(155.0, scaleItem(egg, null).calories, 1e-9)
    }

    @Test
    fun `rounding happens once, on the sums`() {
        val bit = EstimateItem("Butter dab", 1.0, 3.6, mapOf(Metric.Fat to 0.4))
        val rows = (0 until 10).map { ReviewRow(it, bit, "1") }
        assertEquals(ItemTotals(36, mapOf(Metric.Fat to 4)), sumItems(rows, listOf(Metric.Fat)))
    }

    @Test
    fun `only tracked macros are summed`() {
        val t = sumItems(listOf(ReviewRow(0, egg, "100")), listOf(Metric.Protein))
        assertEquals(mapOf(Metric.Protein to 13), t.macros)
    }

    @Test
    fun `grams take a decimal comma and an empty field is invalid`() {
        assertEquals(80.5, ReviewRow(0, egg, "80,5").grams!!, 1e-9)
        assertFalse(ReviewRow(0, egg, "80,5").invalid)
        assertNull(ReviewRow(0, egg, "").grams)
        assertTrue(ReviewRow(0, egg, "").invalid)
        assertTrue(ReviewRow(0, egg, "-5").invalid)
        assertTrue(ReviewRow(0, egg, "abc").invalid)
    }

    @Test
    fun `an emoji counts as one character, as on the server`() {
        assertEquals(3, descriptionLength("a🥚b"))
    }
}
