package to.schauer.schautrack.ui.shell

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.ui.theme.DarkBase
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.theme.toHex

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ThemeControllerTest {
    private fun store() = PrefsSessionStore(RuntimeEnvironment.getApplication())

    @Test
    fun `dark and graphite persist and a new instance reads them back`() {
        val first = ThemeController(store())
        assertEquals(ThemePref.System, first.pref)
        assertEquals(DarkBase, first.darkBase)

        first.updatePref(ThemePref.Dark)
        first.updateDarkBase(Color(0xFF242424))

        val second = ThemeController(store())
        assertEquals(ThemePref.Dark, second.pref)
        assertEquals("#242424", second.darkBase.toHex())
        assertEquals("dark", store().themePref)
    }

    @Test
    fun `a base outside the range is clamped before it is stored`() {
        val t = ThemeController(store())
        t.updateDarkBase(Color(0xFF404040))
        assertEquals("#262626", store().darkBase)
    }

    @Test
    fun `theme survives sign-out`() {
        val s = store()
        ThemeController(s).updatePref(ThemePref.Light)
        s.clear()
        assertEquals(ThemePref.Light, ThemeController(store()).pref)
    }

    // Review round 1: the stored base reaches the colours actually drawn (AppTheme → SchautrackTheme → darkStColors).
    @Test
    fun `the stored dark base is the background the app draws`() {
        val controller = ThemeController(store())
        controller.updatePref(ThemePref.Dark)
        controller.updateDarkBase(Color(0xFF242424))
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        var drawn: StColors? = null
        activity.setContent { AppTheme(controller) { drawn = LocalStColors.current } }
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("#242424", drawn!!.background.toHex())
        assertEquals("#2F2F2F", drawn!!.card.toHex())

        // A live change in Settings redraws with the new base.
        controller.updateDarkBase(Color(0xFF000000))
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("#000000", drawn!!.background.toHex())
    }
}
