package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Design review r1 #18: amount fields start empty; a grey "0" hint read as a value already entered. */
class AmountPlaceholderTest {
    @Test
    fun `amount fields start empty with no zero hint`() {
        assertNull(AMOUNT_PLACEHOLDER)
        val form = ManualForm()
        assertEquals("", form.calories)
    }
}
