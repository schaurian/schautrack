package to.schauer.schautrack.ui.today

import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Macros
import to.schauer.schautrack.data.model.Metric

/**
 * Server #896 / web #899: under macro auto-calc an entry without protein, carbs
 * or fat keeps the calories it was given, and those can be corrected; the app hid
 * the calorie field for every auto-calc entry.
 */
class EntryCaloriesEditableTest {
    private fun entry(m: Macros) = Entry(id = 1, date = "2026-12-23", calories = 120, macros = m)

    @Test
    fun `under auto-calc the calories are editable exactly when the entry has no protein, carbs or fat`() {
        val cases = listOf(
            Macros() to true,
            Macros(protein = 0, carbs = 0, fat = 0) to true, // a zero counts as empty
            Macros(fiber = 8, sugar = 20) to true, // fiber and sugar do not count
            Macros(protein = 30) to false,
            Macros(carbs = 1) to false,
            Macros(fat = 2, fiber = 3) to false,
        )
        for ((m, want) in cases) {
            assertEquals("$m", want, entryCaloriesEditable(entry(m), caloriesEnabled = true, autoCalc = true))
        }
    }

    @Test
    fun `without auto-calc the calories are always editable, and never when calories are off`() {
        assertEquals(true, entryCaloriesEditable(entry(Macros(protein = 30)), caloriesEnabled = true, autoCalc = false))
        assertEquals(false, entryCaloriesEditable(entry(Macros()), caloriesEnabled = false, autoCalc = true))
        assertEquals(false, entryCaloriesEditable(entry(Macros()), caloriesEnabled = false, autoCalc = false))
    }

    @Test
    fun `the sheet's own macro fields decide, so one save never sets calories beside new protein`() {
        val plain = entry(Macros())
        // Typing protein into a P/C/F-free entry hides the calories (the server would refuse both at once).
        assertEquals(false, entryCaloriesEditable(plain, true, true, mapOf(Metric.Protein to "12")))
        // Clearing the only energy macro, or setting it to zero, makes them editable again.
        val withFat = entry(Macros(fat = 5))
        assertEquals(true, entryCaloriesEditable(withFat, true, true, mapOf(Metric.Fat to "")))
        assertEquals(true, entryCaloriesEditable(withFat, true, true, mapOf(Metric.Fat to "0")))
        // A field still being typed keeps the stored value; fiber in the sheet does not count.
        assertEquals(false, entryCaloriesEditable(withFat, true, true, mapOf(Metric.Fat to "5+")))
        assertEquals(true, entryCaloriesEditable(plain, true, true, mapOf(Metric.Fiber to "9")))
        // A disabled macro (no field) keeps its stored value.
        assertEquals(false, entryCaloriesEditable(entry(Macros(carbs = 4)), true, true, mapOf(Metric.Protein to "")))
    }
}
