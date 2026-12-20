package to.schauer.schautrack.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Design review r1, P3: unselected control outlines reach 3:1, and the dark switch's "on" knob reads as on. */
class ControlContrastTest {
    private fun contrast(a: Color, b: Color): Float {
        val (hi, lo) = listOf(a.luminance(), b.luminance()).sortedDescending()
        return (hi + 0.05f) / (lo + 0.05f)
    }

    @Test
    fun `unselected checkbox and segment outlines are at least 3 to 1 on cards in both themes`() {
        for (c in listOf(lightStColors(), darkStColors(), darkStColors(Color(0xFF242424)))) {
            for (surface in listOf(c.card, c.background)) {
                val r = contrast(c.controlBorder, surface)
                assertTrue("controlBorder on ${if (c.isDark) "dark" else "light"} surface is $r:1", r >= 3f)
            }
        }
    }

    @Test
    fun `the purple logo tile's edge is at least 3 to 1 on every surface it sits on`() {
        for (c in listOf(lightStColors(), darkStColors(), darkStColors(Color(0xFF242424)))) {
            for (surface in listOf(c.background, c.card, c.popover)) {
                val r = contrast(c.brandBorder, surface)
                assertTrue("brandBorder on ${if (c.isDark) "dark" else "light"} surface is $r:1", r >= 3f)
            }
        }
        // Light draws no visible edge: it is the fill itself.
        assertEquals(lightStColors().brand, lightStColors().brandBorder)
    }

    @Test
    fun `in dark mode the on knob is brighter than the off knob`() {
        val d = darkStColors()
        assertTrue(d.switchThumb(true).luminance() > d.switchThumb(false).luminance())
        // ...and "off" is not the brightest thing on the row.
        assertTrue(d.switchThumb(false).luminance() < d.foreground.luminance())
        val l = lightStColors()
        assertTrue(l.switchThumb(true) == l.background && l.switchThumb(false) == l.background)
    }
}
