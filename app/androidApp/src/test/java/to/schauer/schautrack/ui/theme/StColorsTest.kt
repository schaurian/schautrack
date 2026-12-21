package to.schauer.schautrack.ui.theme

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The web's palette (docs/design/theme.md at redesign 9898f8ba, native hand-off) and the one-base dark derivation. */
class StColorsTest {

    @Test
    fun `default dark surfaces resolve to the web's values`() {
        // theme.md: "Dark surfaces resolve to: background #1a1a1a, card #252525, popover #2a2a2a,
        // muted/secondary #313131, accent #203b46, border #3a3a3a, input #4c4c4c".
        val d = darkStColors()
        assertEquals("#1A1A1A", d.background.toHex())
        assertEquals("#252525", d.card.toHex())
        assertEquals("#2A2A2A", d.popover.toHex())
        assertEquals("#313131", d.muted.toHex())
        assertEquals("#313131", d.secondary.toHex())
        assertEquals("#203B46", d.accent.toHex())
        assertEquals("#3A3A3A", d.border.toHex())
        assertEquals("#4C4C4C", d.input.toHex())
        assertEquals("#38BDF8", d.primary.toHex())
        assertEquals("#082F49", d.primaryFg.toHex())
        assertEquals("#EDEDED", d.foreground.toHex())
        assertEquals("#A3A3A3", d.mutedFg.toHex())
    }

    @Test
    fun `graphite base steps from its own value`() {
        val g = darkStColors(Color(0xFF242424))
        assertEquals("#242424", g.background.toHex())
        assertEquals("#2F2F2F", g.card.toHex())
        // Round-2 finding 12: the field and card strokes follow the chosen base too.
        assertEquals("#333333", g.popover.toHex())
        assertEquals("#3A3A3A", g.muted.toHex())
        assertEquals("#434343", g.border.toHex())
        assertEquals("#545454", g.input.toHex())
        val black = darkStColors(Color(0xFF000000))
        assertEquals("#242424", black.border.toHex())
        assertEquals("#383838", black.input.toHex())
    }

    @Test
    fun `presets are black, dark grey, graphite and the default is dark grey`() {
        assertEquals(listOf("#000000", "#1A1A1A", "#242424"), DarkBasePresets.map { it.toHex() })
        assertEquals(DarkBase, DarkBasePresets[1])
    }

    @Test
    fun `base is clamped to 26 and neutralised to grey`() {
        assertEquals("#262626", clampDarkBase(Color(0xFF404040)).toHex())
        assertEquals("#202020", clampDarkBase(Color(0xFF102030)).toHex())
        assertEquals("#262626", darkStColors(Color(0xFFFFFFFF)).background.toHex())
    }

    @Test
    fun `every text colour keeps 4_5 to 1 on background, card and popover for every preset and the clamp maximum`() {
        val sets = DarkBasePresets.map { darkStColors(it) } + darkStColors(Color(0xFF262626)) + lightStColors()
        for (c in sets) {
            val texts = mapOf("foreground" to c.foreground, "muted-foreground" to c.mutedFg, "primary" to c.primary,
                "destructive" to c.destructiveText, "success" to c.success, "warning" to c.warning,
                "kcal" to c.macro.kcal, "protein" to c.macro.protein, "carbs" to c.macro.carbs,
                "fat" to c.macro.fat, "fiber" to c.macro.fiber, "sugar" to c.macro.sugar)
            for ((sn, surface) in mapOf("background" to c.background, "card" to c.card, "popover" to c.popover)) {
                for ((tn, t) in texts) {
                    val ratio = contrastRatio(t, surface)
                    assertTrue("${c.background.toHex()}: $tn on $sn is $ratio", ratio >= 4.5)
                }
            }
        }
    }

    @Test
    fun `status colours are the web's in each theme`() {
        val l = lightStColors(); val d = darkStColors()
        assertEquals(listOf("#15803D", "#B45309", "#B91C1C"), listOf(l.success, l.warning, l.destructiveText).map { it.toHex() })
        assertEquals(listOf("#4ADE80", "#FBBF24", "#F87777"), listOf(d.success, d.warning, d.destructiveText).map { it.toHex() })
        // One logo colour everywhere: the tile and mark are public/logo.svg's purple in both themes.
        assertEquals(listOf("#7E22CE", "#F3E8FF"), listOf(l.brand, l.brandFg).map { it.toHex() })
        assertEquals(listOf("#7E22CE", "#F3E8FF"), listOf(d.brand, d.brandFg).map { it.toHex() })
        assertEquals("#4F46E5", l.macro.of("calories")?.toHex())
        assertEquals("#22D3EE", d.macro.of("protein")?.toHex())
    }

    @Test
    fun `every macro and chart colour is the web's, by API key, in both themes`() {
        // docs/design/theme.md, "Hand-off for the Android and iOS apps": macro kcal..sugar and chart 1-5.
        val keys = listOf("calories", "protein", "carbs", "fat", "fiber", "sugar")
        val l = lightStColors(); val d = darkStColors()
        assertEquals(
            listOf("#4F46E5", "#0E7490", "#7C3AED", "#C2410C", "#4D7C0F", "#BE185D"),
            keys.map { l.macro.of(it)?.toHex() },
        )
        assertEquals(
            listOf("#8B95F9", "#22D3EE", "#A78BFA", "#FB923C", "#A3E635", "#F472B6"),
            keys.map { d.macro.of(it)?.toHex() },
        )
        assertEquals(l.macro.kcal, l.macro.of("kcal"))
        assertNull(l.macro.of("water"))
        assertEquals(listOf("#0369A1", "#9333EA", "#15803D", "#B45309", "#BE185D"), l.chart.map { it.toHex() })
        assertEquals(listOf("#38BDF8", "#C084FC", "#4ADE80", "#FBBF24", "#F472B6"), d.chart.map { it.toHex() })
    }

    @Test
    fun `light tokens match the web's root variables`() {
        val l = lightStColors()
        assertEquals("#18181B", l.foreground.toHex())
        assertEquals("#0369A1", l.primary.toHex())
        assertEquals("#F4F4F5", l.muted.toHex())
        assertEquals("#52525B", l.mutedFg.toHex())
        assertEquals("#E0F2FE", l.accent.toHex())
        assertEquals("#E4E4E7", l.border.toHex())
        assertEquals("#D4D4D8", l.input.toHex())
        assertEquals("#0284C7", l.ring.toHex())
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
