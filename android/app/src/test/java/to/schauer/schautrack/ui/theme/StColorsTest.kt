package to.schauer.schautrack.ui.theme

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The dark ramp (parity plan, Decided question 3) and the token contract (Task A1, tests 1–5). */
class StColorsTest {

    @Test
    fun `default dark ramp is the agreed table`() {
        val d = darkStColors()
        assertEquals("#1A1A1A", d.background.toHex())
        assertEquals("#212121", d.card.toHex())
        assertEquals("#242424", d.popover.toHex())
        assertEquals("#2A2A2A", d.muted.toHex())
        assertEquals("#2A2A2A", d.secondary.toHex())
        assertEquals("#2A2A2A", d.accent.toHex())
        assertEquals("#333333", d.border.toHex())
        assertEquals("#474747", d.input.toHex())
        assertEquals("#1A1A1A", d.primaryFg.toHex())
        assertEquals("#A3A3A3", d.mutedFg.toHex())
    }

    @Test
    fun `graphite base steps from its own value`() {
        val g = darkStColors(Color(0xFF242424))
        assertEquals("#242424", g.background.toHex())
        assertEquals("#2B2B2B", g.card.toHex())
    }

    @Test
    fun `presets are black, dark grey, graphite and the default is dark grey`() {
        assertEquals(listOf("#000000", "#1A1A1A", "#242424"), DarkBasePresets.map { it.toHex() })
        assertEquals(DarkBase, DarkBasePresets[1])
    }

    @Test
    fun `base is clamped to 2A and neutralised to grey`() {
        assertEquals("#2A2A2A", clampDarkBase(Color(0xFF404040)).toHex())
        assertEquals("#202020", clampDarkBase(Color(0xFF102030)).toHex())
        assertEquals("#2A2A2A", darkStColors(Color(0xFFFFFFFF)).background.toHex())
    }

    @Test
    fun `muted text keeps 4_5 to 1 on cards for every preset and the clamp maximum`() {
        val sets = DarkBasePresets.map { darkStColors(it) } + darkStColors(Color(0xFF2A2A2A)) + lightStColors()
        for (c in sets) {
            val ratio = contrastRatio(c.mutedFg, c.card)
            assertTrue("${c.background.toHex()}: muted-foreground on card is $ratio", ratio >= 4.5)
        }
    }

    @Test
    fun `destructive text is foreground in dark and red in light`() {
        assertEquals(darkStColors().foreground, darkStColors().destructiveText)
        assertEquals("#DC2626", lightStColors().destructiveText.toHex())
        assertEquals("#DC2626", darkStColors().destructive.toHex())
    }

    @Test
    fun `light tokens match the web's root variables`() {
        val l = lightStColors()
        assertEquals("#F5F5F5", l.muted.toHex())
        assertEquals("#737373", l.mutedFg.toHex())
        assertEquals("#E5E5E5", l.border.toHex())
        assertEquals("#D4D4D4", l.input.toHex())
    }

    @Test
    fun `theme pref and hex parse round trip`() {
        assertEquals(ThemePref.Dark, ThemePref.parse("dark"))
        assertEquals(ThemePref.System, ThemePref.parse("nonsense"))
        assertEquals(ThemePref.System, ThemePref.parse(null))
        assertEquals(Color(0xFF242424), parseHexColor("#242424"))
        assertNull(parseHexColor("#24242"))
    }
}
