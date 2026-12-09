package to.schauer.schautrack.ui.design

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.platform.formatGroupedInt
import java.util.Locale

/** Design review r1 P3: the ring reads "870" over "/ 3,157", grouped in the device locale, like the web. */
class RingGoalTextTest {
    private val original = Locale.getDefault()

    @After
    fun restore() = Locale.setDefault(original)

    @Test
    fun `the goal is grouped and set off by a spaced slash`() {
        Locale.setDefault(Locale.US)
        assertEquals("/ 3,157", ringGoalText(3157, "kcal"))
        assertEquals("/ 140g", ringGoalText(140, "g"))
        assertEquals("2,150", formatGroupedInt(2150))
        Locale.setDefault(Locale.GERMANY)
        assertEquals("/ 3.157", ringGoalText(3157, "kcal"))
    }
}
