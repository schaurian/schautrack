package to.schauer.schautrack.ui.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The web's chartScale.test.ts cases, against the Kotlin port. */
class ChartScaleTest {
    @Test
    fun `round ticks for the domain that motivated the helper`() {
        assertEquals(listOf(80.0, 90.0, 100.0, 110.0, 120.0, 130.0), ChartScale.niceTicks(75.8, 134.0, 6))
    }

    @Test
    fun `ticks stay inside the domain, step from 1-2-5 family, near the count, free of drift`() {
        for ((lo, hi) in listOf(75.8 to 134.0, 54.7 to 130.0, 0.0 to 1.0, -20.0 to 5.0, 1000.0 to 9000.0, 0.3 to 0.9, 99.4 to 100.6)) {
            val ticks = ChartScale.niceTicks(lo, hi, 6)
            assertTrue("$lo..$hi: $ticks", ticks.all { it in lo..hi })
            assertTrue("$lo..$hi: $ticks", ticks.size > 1)
            val step = Math.round((ticks[1] - ticks[0]) * 1e6) / 1e6
            val mantissa = Math.round(step / Math.pow(10.0, Math.floor(Math.log10(step))) * 1e6) / 1e6
            assertTrue("step $step for $lo..$hi", mantissa == 1.0 || mantissa == 2.0 || mantissa == 5.0)
            for (t in ticks) assertEquals(t, Math.round(t * 1e6) / 1e6, 0.0)
        }
        for ((lo, hi) in listOf(75.8 to 134.0, 54.7 to 130.0, 0.0 to 1.0, 1000.0 to 9000.0)) {
            assertTrue(ChartScale.niceTicks(lo, hi, 6).size in 4..9)
        }
        assertEquals(listOf(80.0), ChartScale.niceTicks(80.0, 80.0, 6))
    }

    @Test
    fun `the band is clamped to the domain and dropped when outside`() {
        assertEquals(76.0..78.5, ChartScale.clampRange(60.0, 78.5, 76.0, 84.0))
        assertNull(ChartScale.clampRange(50.0, 70.0, 76.0, 84.0))
    }
}
