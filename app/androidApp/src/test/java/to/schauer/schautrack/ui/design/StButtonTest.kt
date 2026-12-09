package to.schauer.schautrack.ui.design

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.LocalContentColor
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.theme.darkStColors
import to.schauer.schautrack.ui.theme.lightStColors

/** Task A1 test 8: the destructive-outline label is foreground in dark, red in light. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class StButtonTest {

    /** Composes a real StButton under [pref] and returns the content colour its label gets. */
    private fun labelColour(pref: ThemePref, variant: StButtonVariant, enabled: Boolean = true, loading: Boolean = false): Color? {
        var seen: Color? = null
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme(pref = pref) {
                StButton(onClick = {}, variant = variant, enabled = enabled, loading = loading) { seen = LocalContentColor.current }
            }
        }
        shadowOf(Looper.getMainLooper()).idle()
        return seen
    }

    @Test
    fun `destructive outline text is the destructive colour under dark`() {
        assertEquals(darkStColors().destructive, labelColour(ThemePref.Dark, StButtonVariant.DestructiveOutline))
    }

    @Test
    fun `destructive outline text is destructive red under light`() {
        assertEquals(lightStColors().destructive, labelColour(ThemePref.Light, StButtonVariant.DestructiveOutline))
    }

    @Test
    fun `default button label is primary-foreground`() {
        assertEquals(darkStColors().primaryFg, labelColour(ThemePref.Dark, StButtonVariant.Default))
    }

    @Test
    fun `a disabled primary button is muted grey, not half-transparent sky`() {
        for (pref in listOf(ThemePref.Dark, ThemePref.Light)) {
            val c = if (pref == ThemePref.Dark) darkStColors() else lightStColors()
            assertEquals("$pref label", c.mutedFg, labelColour(pref, StButtonVariant.Default, enabled = false))
            val off = stButtonDisabledColors(StButtonVariant.Default, c)
            assertEquals("$pref fill", c.muted, off.container)
            assertEquals("$pref fill is opaque", 1f, off.container.alpha)
        }
    }

    @Test
    fun `a loading button keeps its colours`() {
        assertEquals(darkStColors().primaryFg, labelColour(ThemePref.Dark, StButtonVariant.Default, loading = true))
    }

    @Test
    fun `every disabled variant has an opaque, muted label`() {
        for (c in listOf(darkStColors(), lightStColors())) for (v in StButtonVariant.entries) {
            val off = stButtonDisabledColors(v, c)
            assertEquals("$v dark=${c.isDark}", c.mutedFg, off.content)
        }
    }

    @Test
    fun `variant table keeps red to destructive roles`() {
        for (dark in listOf(false, true)) {
            val c = if (dark) darkStColors() else lightStColors()
            for (v in StButtonVariant.entries) {
                val bc = stButtonColors(v, c)
                val redText = bc.content == c.destructive
                val expectRedText = v == StButtonVariant.DestructiveOutline || v == StButtonVariant.DestructiveGhost
                assertEquals("$v dark=$dark red text", expectRedText, redText)
            }
            assertEquals(c.destructive, stButtonColors(StButtonVariant.DestructiveOutline, c).border)
            assertNull(stButtonColors(StButtonVariant.Default, c).border)
            // The row action (a todo's Remove): red text, no fill, no border — the web's ghost text-destructive.
            assertEquals(StButtonColors(Color.Transparent, c.destructive, null), stButtonColors(StButtonVariant.DestructiveGhost, c))
        }
    }
}
