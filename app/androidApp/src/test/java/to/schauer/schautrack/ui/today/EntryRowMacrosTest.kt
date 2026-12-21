package to.schauer.schautrack.ui.today

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.MacroSet
import to.schauer.schautrack.data.model.Macros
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
 * The entry row shows every macro the viewer tracks, an empty one as "–", and
 * each is a tap target that opens the edit sheet; the row menu has no Edit.
 * Entry 6 has no macros at all; entry 5 has protein only.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class EntryRowMacrosTest {
    private val friend = 99L

    // Every compose root created during the test, popups and sheets included (they are
    // windows of their own). Compose's test rule tracks them the same way; walking
    // WindowManagerGlobal instead found them in isolation but not in the full suite.
    private val created = mutableListOf<ViewRootForTest>()

    @After
    fun forgetRoots() {
        ViewRootForTest.onViewCreatedCallback = null
    }

    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    private fun show(viewFriend: Boolean = false) {
        val fake = FakeApis()
        val me: Me = fakeMe().let {
            // Calories, protein, carbs, fat and fiber on; sugar off.
            it.copy(user = it.user.copy(onboardingCompleted = true, enabled = MacroSet(true, true, true, true, true, false)))
        }
        fake.links.links = Links(listOf(Link(userId = friend, email = "kim@example.org", sharesWithMe = Shares(nutrition = true), macrosEnabled = mapOf("calories" to true, "protein" to true, "carbs" to true))))
        fake.entries.entries += Entry(id = 5, date = me.server.today, calories = 120, name = "Shake", macros = Macros(protein = 30))
        fake.entries.entries += Entry(id = 6, date = me.server.today, calories = 0, name = "Water", macros = Macros())
        ViewRootForTest.onViewCreatedCallback = { created += it }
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
    }

    /** The roots still on screen: a closed popup or sheet detaches. */
    private fun roots(): List<ViewRootForTest> = created.filter { it.view.isAttachedToWindow }

    private fun nodes(): List<SemanticsNode> {
        val out = mutableListOf<SemanticsNode>()
        fun walk(n: SemanticsNode) {
            out += n
            n.children.forEach(::walk)
        }
        roots().forEach { walk(it.semanticsOwner.unmergedRootSemanticsNode) }
        return out
    }

    private fun tag(n: SemanticsNode) = n.config.getOrNull(SemanticsProperties.TestTag)
    private fun node(t: String) = nodes().singleOrNull { tag(it) == t }
    private fun texts(n: SemanticsNode): String =
        (n.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + n.children.map(::texts)).joinToString("")

    @Test
    fun `an entry without macros shows every tracked macro as a dash`() {
        show()
        for (k in listOf("protein", "carbs", "fat", "fiber")) {
            val n = node("entry-macro-6-$k")
            assertNotNull("entry-macro-6-$k shown", n)
            assertTrue("$k is a dash: ${texts(n!!)}", texts(n).endsWith("–"))
        }
        assertNull("sugar is not tracked", node("entry-macro-6-sugar"))
        // Fiber is "Fi", as on the web: it used to take the label's first letter, "F", like fat.
        assertEquals("Fi–", texts(node("entry-macro-6-fiber")!!))
        assertEquals("F–", texts(node("entry-macro-6-fat")!!))
        assertEquals("P30", texts(node("entry-macro-5-protein")!!))
        assertEquals("C–", texts(node("entry-macro-5-carbs")!!))
        assertEquals(listOf("Protein –"), node("entry-macro-6-protein")!!.config.getOrNull(SemanticsProperties.ContentDescription))
    }

    @Test
    fun `tapping an empty macro opens the edit sheet`() {
        show()
        assertNull(node("entry-edit-sheet"))
        node("entry-macro-6-carbs")!!.config[SemanticsActions.OnClick].action!!.invoke()
        settle()
        assertNotNull("edit sheet open", node("entry-edit-sheet"))
        assertNotNull(node("entry-edit-carbs"))
    }

    @Test
    fun `the row menu has no Edit item`() {
        show()
        node("entry-actions-6")!!.config[SemanticsActions.OnClick].action!!.invoke()
        settle()
        val tags = nodes().mapNotNull(::tag)
        assertTrue("menu open: $tags", "delete-entry-6" in tags && "save-food-6" in tags)
        assertFalse("no Edit in the menu: $tags", tags.any { it.startsWith("edit-entry-") })
    }

    @Test
    fun `a friend's empty macros are dashes that are not tap targets`() {
        show(viewFriend = true)
        val carbs = node("entry-macro-6-carbs")!!
        assertEquals("C–", texts(carbs))
        assertNull("not clickable in a friend's view", carbs.config.getOrNull(SemanticsActions.OnClick))
        assertNull("fat is not shared", node("entry-macro-6-fat"))
    }
}
