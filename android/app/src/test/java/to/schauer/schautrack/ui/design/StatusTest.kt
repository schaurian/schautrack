package to.schauer.schautrack.ui.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.ui.theme.darkStColors
import to.schauer.schautrack.ui.theme.lightStColors

/** Status colours as the web's lib/status.ts: success, warning (dashed ring), destructive, muted. */
class StatusTest {

    @Test
    fun `status strokes are success, dashed warning, destructive and muted`() {
        for (c in listOf(lightStColors(), darkStColors())) {
            assertEquals(c.destructive, statusStroke(Status.Danger, c).color)
            assertEquals(c.success, statusStroke(Status.Success, c).color)
            val w = statusStroke(Status.Warning, c)
            assertEquals(c.warning, w.color)
            assertTrue(w.dashed)
            assertFalse(w.hatched)
            assertFalse(statusStroke(Status.Success, c).dashed)
            assertEquals(c.mutedFg, statusStroke(Status.None, c).color)
        }
    }

    @Test
    fun `status figures take the status colour`() {
        for (c in listOf(lightStColors(), darkStColors())) {
            assertEquals(c.destructive, statusTextColor(Status.Danger, c))
            assertEquals(c.success, statusTextColor(Status.Success, c))
            assertEquals(c.warning, statusTextColor(Status.Warning, c))
            assertEquals(c.mutedFg, statusTextColor(Status.None, c))
        }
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
