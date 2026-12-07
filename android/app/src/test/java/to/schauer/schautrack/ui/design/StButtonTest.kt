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
    private fun labelColour(pref: ThemePref, variant: StButtonVariant): Color? {
        var seen: Color? = null
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme(pref = pref) {
                StButton(onClick = {}, variant = variant) { seen = LocalContentColor.current }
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
    fun `variant table keeps red to destructive roles`() {
        for (dark in listOf(false, true)) {
            val c = if (dark) darkStColors() else lightStColors()
            for (v in StButtonVariant.entries) {
                val bc = stButtonColors(v, c)
                val redText = bc.content == c.destructive
                val expectRedText = v == StButtonVariant.DestructiveOutline
                assertEquals("$v dark=$dark red text", expectRedText, redText)
            }
            assertEquals(c.destructive, stButtonColors(StButtonVariant.DestructiveOutline, c).border)
            assertNull(stButtonColors(StButtonVariant.Default, c).border)
        }
    }
}
