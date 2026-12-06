package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Task L1 test 3: in a friend's view every write control is absent from the
 * composed tree (no Add food FAB, no entry actions), while the same entry row
 * renders. The self view is the positive control, so the check is not vacuous.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TodayScreenFriendTest {
    private val friend = 99L

    private fun me(): Me = fakeMe().let { it.copy(user = it.user.copy(onboardingCompleted = true)) }

    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    /** Composes TodayScreen with fakes, optionally switched to the friend, and returns every test tag in the tree. */
    private fun tags(viewFriend: Boolean): Set<String> {
        val fake = FakeApis()
        val me = me()
        fake.links.links = Links(listOf(Link(userId = friend, email = "kim@example.org", sharesWithMe = Shares(nutrition = true, weight = true))))
        fake.entries.entries += Entry(id = 5, date = me.server.today, calories = 420, name = "Soup")
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
        if (viewFriend) {
            vm.selectUser(friend)
            settle()
        }
        activity.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    TodayScreen(
                        fake.apis, me, NavState(), MutableSharedFlow<ServerEvent>(), TourController(),
                        onMeChanged = {}, onSessionExpired = {}, viewModel = vm,
                    )
                }
            }
        }
        settle()
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val out = mutableSetOf<String>()
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { out += it }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return out
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `own day shows the FAB and entry actions`() {
        val t = tags(viewFriend = false)
        assertTrue(t.toString(), "entry-row-5" in t)
        assertTrue(t.toString(), "add-entry" in t)
        assertTrue(t.toString(), "entry-actions-5" in t)
        assertTrue(t.toString(), "weight-edit" in t)
    }

    @Test
    fun `friend view has no write control`() {
        val t = tags(viewFriend = true)
        assertTrue("the friend's entry is shown: $t", "entry-row-5" in t)
        assertTrue(t.toString(), "read-only-badge" in t)
        assertFalse("no Add food in a friend's view: $t", "add-entry" in t)
        assertTrue("no entry actions in a friend's view: $t", t.none { it.startsWith("entry-actions-") || it.startsWith("edit-entry-") || it.startsWith("delete-entry-") })
        assertFalse("no weight edit in a friend's view: $t", "weight-edit" in t)
        assertFalse("no empty-day add button in a friend's view: $t", "empty-add" in t)
    }
}
