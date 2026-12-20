package to.schauer.schautrack.ui.settings

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A saved food is edited by tapping it, as on the web, where tapping the name
 * renames it. The row used to carry a separate pencil "Edit" button as well;
 * it was the only caller of `vm.edit`, so the tap must take that over.
 */
class SavedFoodsRowEditTest {
    private val foodRow: String by lazy {
        val src = to.schauer.schautrack.SourceRoots.file("to/schauer/schautrack/ui/settings/sections/SavedFoodsSection.kt").readText()
        val start = src.indexOf("private fun FoodRow(")
        check(start >= 0) { "FoodRow not found" }
        val end = src.indexOf("\n@Composable", start)
        src.substring(start, if (end < 0) src.length else end)
    }

    @Test
    fun `tapping the food opens its editor`() {
        val tap = Regex("""\.clickable\([^{]*role = Role\.Button[^{]*\{\s*vm\.edit\(food\)\s*\}""")
        assertTrue("FoodRow must open the editor from a clickable row:\n$foodRow", tap.containsMatchIn(foodRow))
    }

    @Test
    fun `the row has no separate Edit button`() {
        assertFalse("FoodRow still has a pencil Edit button", "LucideIcons.Pencil" in foodRow)
        assertFalse("FoodRow still has the saved-foods-edit button", "saved-foods-edit-" in foodRow)
    }
}
