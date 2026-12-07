package to.schauer.schautrack.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.contentColorFor
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Dark mode is dark GREY by default, derived from the single [DarkBase]; Black
 * is an opt-in preset. Pure black remains only in `scrim` (behind dialogs) and
 * in the Black preset itself.
 */
class DarkThemeTest {

    private val dark = darkStColors()
    private val darkScheme = dark.toColorScheme()

    /** Every role a screen, card, sheet, field or bar can be painted with. */
    private fun ColorScheme.backgrounds(): Map<String, Color> = mapOf(
        "background" to background, "surface" to surface, "surfaceVariant" to surfaceVariant,
        "surfaceDim" to surfaceDim, "surfaceBright" to surfaceBright,
        "surfaceContainerLowest" to surfaceContainerLowest, "surfaceContainerLow" to surfaceContainerLow,
        "surfaceContainer" to surfaceContainer, "surfaceContainerHigh" to surfaceContainerHigh,
        "surfaceContainerHighest" to surfaceContainerHighest, "primaryContainer" to primaryContainer,
        "secondaryContainer" to secondaryContainer, "tertiaryContainer" to tertiaryContainer,
        "errorContainer" to errorContainer, "inverseOnSurface" to inverseOnSurface,
        // The strokes: field borders (input) and card borders (border).
        "outline" to outline, "outlineVariant" to outlineVariant,
    )

    @Test
    fun `no default dark background role is pure black`() {
        for ((role, c) in darkScheme.backgrounds()) assertFalse("dark $role is Color.Black", c == Color.Black)
    }

    @Test
    fun `changing the one base re-themes every dark background`() {
        val other = Color(0xFF242424)
        val scheme = darkStColors(other).toColorScheme()
        assertEquals(other, scheme.background)
        for ((role, c) in scheme.backgrounds()) {
            assertNotEquals("dark $role ignores the base", darkScheme.backgrounds()[role], c)
            assertTrue("dark $role is darker than the base", c.red >= other.red)
        }
    }

    /**
     * contentColorFor() walks the roles in a fixed order, and several roles share
     * a value. Twice before a card or sheet resolved to red or to secondary grey
     * text; every surface a component paints must resolve to `foreground`.
     */
    @Test
    fun `text on every surface is foreground, never red or muted, in light and all presets`() {
        val sets = listOf(lightStColors()) + DarkBasePresets.map { darkStColors(it) } + darkStColors(Color(0xFF262626))
        for (c in sets) {
            val s = c.toColorScheme()
            for ((name, surface) in listOf("background" to c.background, "card" to c.card, "popover" to c.popover, "muted" to c.muted)) {
                assertEquals("${c.background.toHex()} $name", c.foreground, s.contentColorFor(surface))
            }
            assertEquals(c.primaryFg, s.contentColorFor(c.primary))
        }
    }

    @Test
    fun `light mode is near-black on white with the sky primary`() {
        val s = lightStColors().toColorScheme()
        assertEquals(Color.White, s.background)
        assertEquals("#18181B", s.onBackground.toHex())
        assertEquals("#0369A1", s.primary.toHex())
    }

    @Test
    fun `no screen paints Color Black and the night window is the dark base`() {
        val ui = File("src/main/java/to/schauer/schautrack")
        assertTrue("run from the app module", ui.isDirectory)
        val offenders = ui.walk().filter { it.extension == "kt" && "ui/theme" !in it.invariantSeparatorsPath }
            .filter { f -> f.readText().let { "Color.Black" in it || Regex("""\bBlack\b""").containsMatchIn(it) } }
            .map { it.name }.toList()
        assertEquals(emptyList<String>(), offenders)
        val night = File("src/main/res/values-night/colors.xml").readText()
        for (name in listOf("bg_1", "bg_2")) {
            assertTrue("values-night $name is not DarkBase", Regex("""name="$name">${DarkBase.toHex()}<""").containsMatchIn(night))
        }
        assertFalse("values-night card is #000000", Regex("""name="card">#0{6}<""").containsMatchIn(night))
    }
}
