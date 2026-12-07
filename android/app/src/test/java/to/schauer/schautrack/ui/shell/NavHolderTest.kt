package to.schauer.schautrack.ui.shell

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

/** Review round 1: a recreated activity (language, dark mode, font scale) keeps the tab and open overlays. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NavHolderTest {
    @Test
    fun `navigation survives activity recreation`() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        var before: NavState? = null
        controller.get().setContent { before = rememberNavState() }
        shadowOf(Looper.getMainLooper()).idle()
        before!!.select(Tab.Settings)
        before!!.open(AddFoodOverlay("2026-12-06"))

        controller.recreate()
        var after: NavState? = null
        controller.get().setContent { after = rememberNavState() }
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(Tab.Settings, after!!.tab)
        assertEquals(AddFoodOverlay("2026-12-06"), after!!.overlay)
    }
}
