package to.schauer.schautrack.ui.theme

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * Round-2 finding 13 (plan M-A3-2): "System" follows the device's night mode;
 * Light and Dark ignore it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SystemThemeTest {
    private fun resolved(): Map<ThemePref, Boolean> {
        val out = mutableMapOf<ThemePref, Boolean>()
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent { for (p in ThemePref.entries) out[p] = p.isDark() }
        shadowOf(Looper.getMainLooper()).idle()
        return out
    }

    @Test
    @Config(qualifiers = "night")
    fun `System is dark on a device in night mode`() {
        assertEquals(mapOf(ThemePref.Light to false, ThemePref.Dark to true, ThemePref.System to true), resolved())
    }

    @Test
    @Config(qualifiers = "notnight")
    fun `System is light on a device in day mode`() {
        assertEquals(mapOf(ThemePref.Light to false, ThemePref.Dark to true, ThemePref.System to false), resolved())
    }
}
