package to.schauer.schautrack.ui.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.ui.theme.darkStColors
import to.schauer.schautrack.ui.theme.lightStColors

/** Status without hue (redesign Decided question 6): only danger is red. */
class StatusTest {

    @Test
    fun `only danger draws in destructive, warning is a dashed hatched foreground`() {
        for (c in listOf(lightStColors(), darkStColors())) {
            assertEquals(c.destructive, statusStroke(Status.Danger, c).color)
            assertEquals(c.foreground, statusStroke(Status.Success, c).color)
            val w = statusStroke(Status.Warning, c)
            assertEquals(c.foreground, w.color)
            assertTrue(w.dashed && w.hatched)
            assertFalse(statusStroke(Status.Success, c).dashed)
            assertEquals(c.mutedFg, statusStroke(Status.None, c).color)
        }
    }

    @Test
    fun `danger figures are foreground text in dark`() {
        val d = darkStColors()
        assertEquals(d.foreground, statusTextColor(Status.Danger, d))
        assertEquals(lightStColors().destructive, statusTextColor(Status.Danger, lightStColors()))
    }

    @Test
    fun `day statuses parse from the days vocabulary`() {
        assertEquals(DotStatus.OverThreshold, DotStatus.parse("over_threshold"))
        assertEquals(DotStatus.Zero, DotStatus.parse("zero"))
        assertEquals(DotStatus.None, DotStatus.parse("bogus"))
    }

    @Test
    fun `toggle group selection is a solid primary fill`() {
        val c = lightStColors()
        assertEquals(c.primary to c.primaryFg, stToggleColors(true, c))
    }
}
