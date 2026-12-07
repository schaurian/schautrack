package to.schauer.schautrack.data

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class EntryFormTest {
    private val original = Entry(
        id = 1, date = "2026-12-06", calories = 400, name = "Oats",
        macros = Macros(protein = 12, carbs = 60),
    )

    @Test
    fun `patch of an untouched form is empty`() {
        assertEquals(JsonObject(emptyMap()), EntryForm.from(original).toPatchBody(original, autoCalc = false))
    }

    @Test
    fun `patch sends changed fields and explicit null for cleared ones`() {
        val form = EntryForm.from(original)
            .copy(calories = "450", name = "")
            .withMacro(MacroKind.Carbs, "")
            .withMacro(MacroKind.Fat, "9")

        val patch = form.toPatchBody(original, autoCalc = false)

        assertEquals(
            JsonObject(
                mapOf(
                    "name" to JsonNull,
                    "calories" to JsonPrimitive(450),
                    "carbs_g" to JsonNull,
                    "fat_g" to JsonPrimitive(9),
                ),
            ),
            patch,
        )
    }

    @Test
    fun `patch never sends calories while the account auto-calculates them`() {
        val form = EntryForm.from(original).copy(calories = "999").withMacro(MacroKind.Protein, "20")
        val patch = form.toPatchBody(original, autoCalc = true)
        assertEquals(JsonObject(mapOf("protein_g" to JsonPrimitive(20))), patch)
    }

    @Test
    fun `create body omits blanks and carries the day`() {
        val body = EntryForm(name = " Apple ", calories = "95", macros = mapOf(MacroKind.Fiber to "4", MacroKind.Sugar to ""))
            .toCreateBody("2026-12-05", autoCalc = false)
        assertEquals(
            JsonObject(
                mapOf(
                    "date" to JsonPrimitive("2026-12-05"),
                    "name" to JsonPrimitive("Apple"),
                    "calories" to JsonPrimitive(95),
                    "fiber_g" to JsonPrimitive(4),
                ),
            ),
            body,
        )
    }

    @Test
    fun `create body leaves calories to the server under auto-calc`() {
        val body = EntryForm(calories = "95", macros = mapOf(MacroKind.Protein to "10")).toCreateBody("2026-12-05", autoCalc = true)
        assertNull(body["calories"])
        assertEquals(JsonPrimitive(10), body["protein_g"])
    }

    @Test
    fun `validation needs calories or a macro and rejects out-of-range grams`() {
        assertNotNull(EntryForm(name = "x").validate(autoCalc = false))
        assertNull(EntryForm(calories = "-50").validate(autoCalc = false)) // corrections are allowed
        assertNotNull(EntryForm(calories = "12a").validate(autoCalc = false))
        assertNotNull(EntryForm(macros = mapOf(MacroKind.Fat to "1000")).validate(autoCalc = false))
        assertNotNull(EntryForm(calories = "100").validate(autoCalc = true))
        assertNull(EntryForm(macros = mapOf(MacroKind.Fat to "10")).validate(autoCalc = true))
    }

    @Test
    fun `day totals sum calories and only the macros that were recorded`() {
        val t = DayTotals.of(
            listOf(
                original,
                original.copy(id = 2, calories = -100, macros = Macros(protein = 3)),
            ),
        )
        assertEquals(300, t.calories)
        assertEquals(mapOf(MacroKind.Protein to 15, MacroKind.Carbs to 60), t.macros)
    }
}
