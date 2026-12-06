package to.schauer.schautrack.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.contentColorFor
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Dark mode is dark GREY, derived from the single [DarkBase] constant. */
class DarkThemeTest {

    /** Every role a screen, card, sheet, field or bar can be painted with. */
    private fun ColorScheme.backgrounds(): Map<String, Color> = mapOf(
        "background" to background, "surface" to surface, "surfaceVariant" to surfaceVariant,
        "surfaceDim" to surfaceDim, "surfaceBright" to surfaceBright,
        "surfaceContainerLowest" to surfaceContainerLowest, "surfaceContainerLow" to surfaceContainerLow,
        "surfaceContainer" to surfaceContainer, "surfaceContainerHigh" to surfaceContainerHigh,
        "surfaceContainerHighest" to surfaceContainerHighest, "primaryContainer" to primaryContainer,
        "secondaryContainer" to secondaryContainer, "tertiaryContainer" to tertiaryContainer,
        "errorContainer" to errorContainer, "inverseOnSurface" to inverseOnSurface, "scrim" to scrim,
    )

    @Test
    fun `no dark background role is pure black`() {
        for ((role, c) in DarkColors.backgrounds()) {
            assertFalse("dark $role is Color.Black", c == Color.Black)
        }
    }

    @Test
    fun `dark palette has the agreed greys`() {
        assertEquals(Color(0xFF1A1A1A), DarkColors.background)
        assertEquals(Color(0xFF1F1F1F), DarkColors.surface)
        assertEquals(Color(0xFF262626), DarkColors.surfaceContainer)
        assertEquals(Color(0xFF2E2E2E), DarkColors.surfaceContainerHigh)
        assertEquals(Color(0xFF3A3A3A), DarkColors.outlineVariant)
        assertEquals(Color(0xFF8A8A8A), DarkColors.outline)
        assertEquals(Color.White, DarkColors.primary)
        assertEquals(DarkBase, DarkColors.onPrimary)
        assertEquals(Color(0xFFA3A3A3), DarkColors.onSurfaceVariant)
        assertEquals(ErrorRedDark, DarkColors.error)
    }

    @Test
    fun `changing the one base re-themes every dark background`() {
        val other = Color(0xFF303030)
        val scheme = darkColors(other)
        assertEquals(other, scheme.background)
        for ((role, c) in scheme.backgrounds()) {
            assertFalse("dark $role ignores the base", c == DarkColors.backgrounds()[role])
            assertTrue("dark $role is darker than the base", c.red >= other.red)
        }
    }

    @Test
    fun `text on dark screens and cards is white, never the error red`() {
        // Cards, the bottom bar and Scaffold take their text colour from contentColorFor(container).
        assertEquals(Color.White, DarkColors.contentColorFor(DarkColors.background))
        assertEquals(Color.White, DarkColors.contentColorFor(DarkColors.surface))
        assertEquals(Color.White, DarkColors.contentColorFor(DarkColors.surfaceContainer)) // entry sheet
        assertEquals(DarkBase, DarkColors.contentColorFor(DarkColors.primary))
    }

    @Test
    fun `light mode stays black on white`() {
        assertEquals(Color.White, LightColors.background)
        assertEquals(Color.Black, LightColors.onBackground)
        assertEquals(Color.Black, LightColors.primary)
    }

    @Test
    fun `no screen paints Color Black and the night window is not black`() {
        val ui = File("src/main/java/to/schauer/schautrack")
        assertTrue("run from the app module", ui.isDirectory)
        val offenders = ui.walk().filter { it.extension == "kt" && "ui/theme" !in it.invariantSeparatorsPath }
            .filter { f -> f.readText().let { "Color.Black" in it || Regex("""\bBlack\b""").containsMatchIn(it) } }
            .map { it.name }.toList()
        assertEquals(emptyList<String>(), offenders)
        val night = File("src/main/res/values-night/colors.xml").readText()
        for (name in listOf("bg_1", "bg_2", "card")) {
            assertFalse("values-night $name is #000000", Regex("""name="$name">#0{6}<""").containsMatchIn(night))
        }
    }
}
