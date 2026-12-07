package to.schauer.schautrack.ui.shell

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.mutableStateOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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

    @Test
    fun `signing out sends the next sign-in to Today with nothing pushed or open`() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val signedOut = mutableStateOf(false)
        var nav: NavState? = null
        controller.get().setContent {
            nav = rememberNavState()
            ResetNavWhileSignedOut(signedOut.value, nav!!)
        }
        shadowOf(Looper.getMainLooper()).idle()
        nav!!.select(Tab.Account)
        nav!!.push(Route.Admin(AdminSection.Invites))
        nav!!.open(AddFoodOverlay("2026-12-07"))
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("signed in, the shell keeps its place", Tab.Account, nav!!.tab)

        signedOut.value = true
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(Tab.Today, nav!!.tab)
        assertNull(nav!!.overlay)
        nav!!.select(Tab.Account)
        assertEquals(Route.Root, nav!!.route)
        // Deliver that last state write before the next Robolectric test: an undelivered global
        // snapshot apply leaves Compose's apply notifier waiting, and a later test stops recomposing.
        shadowOf(Looper.getMainLooper()).idle()
    }
}
