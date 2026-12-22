package to.schauer.schautrack.ui.plan

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Sweep APP-2: iOS maps KeyboardType.Number to the digits-only pad, so a decimal height
 * (175.5 cm, 5.9 ft) could not be typed. Every decimal field of the plan forms asks for
 * the decimal pad; pinned at the source, as the keyboard type is not in the semantics.
 */
class PlanKeyboardTest {
    private val src = to.schauer.schautrack.SourceRoots.file("to/schauer/schautrack/ui/plan/PlanScreen.kt").readText()

    /** The text field call that carries the test tag [tag]. */
    private fun field(tag: String): String {
        val at = src.indexOf("\"$tag\"")
        check(at >= 0) { "$tag not found" }
        return src.substring(src.lastIndexOf("StTextField(", at), at)
    }

    @Test
    fun `height takes a decimal`() {
        assertTrue(field("metrics-height").contains("KeyboardType.Decimal"))
    }
}
