package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.compose.runtime.BroadcastFrameClock
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Recomposer
import androidx.compose.ui.platform.ComposeView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.unit.toSize
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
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
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.TodaySectionSetting
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.data.model.WeightGoal
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Owner, 2026-12-30, mirrored from the web Dashboard: an empty day's Entries
 * card is one line (not a hero block taller than a card with one entry), and
 * the weight card and the weight goal sit together, before the Timeline.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TodayScreenLayoutTest {
    private val friend = 99L
    private var lastPlanCalls = 0

    private fun me(): Me = fakeMe().let { it.copy(user = it.user.copy(onboardingCompleted = true)) }

    /*
     * The composition runs on a Recomposer of this test's own, driven by [clock] on
     * Dispatchers.Main. A ComposeView's default one is bound to a per-thread dispatcher
     * created on the first Robolectric test of the JVM; once another class has composed
     * (ThemeControllerTest does), its frames never come, so effects never start and the
     * weight goal's own fetch (PlanCard's LaunchedEffect) never ran in the full suite.
     */
    private val clock = BroadcastFrameClock()
    private val scope = CoroutineScope(Dispatchers.Main + clock + Job())
    private val recomposer = Recomposer(scope.coroutineContext).also { r -> scope.launch { r.runRecomposeAndApplyChanges() } }

    @After
    fun tearDown() {
        recomposer.cancel()
        scope.cancel()
    }

    private fun settle() {
        repeat(20) {
            Snapshot.sendApplyNotifications()
            clock.sendFrame(System.nanoTime())
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50))
        }
    }

    /** Composes TodayScreen with fakes and returns the bounds of every tagged node (first one per tag), in tree order. */
    private fun bounds(entries: Int, viewFriend: Boolean = false, sections: List<TodaySectionSetting>? = null): Map<String, Rect> {
        val fake = FakeApis()
        val me = me().let { it.copy(user = it.user.copy(todaySections = sections)) }
        fake.plan.plan = Plan(
            goal = WeightGoal(id = 1, startWeight = 84.0, targetWeight = 76.0, paceMode = "rate", status = "active"),
            currentWeight = 80.0,
        )
        fake.links.links = Links(listOf(Link(userId = friend, email = "kim@example.org", sharesWithMe = Shares(nutrition = true, weight = true))))
        // Today's reading, so a friend's day has a weight card to show (the fake ignores the user).
        fake.weight.weights += Weight(me.server.today, 80.0)
        lastPlanCalls = fake.plan.calls("plan").size
        repeat(entries) { i ->
            fake.entries.entries += Entry(id = 5L + i, date = me.server.today, calories = 300, name = "Coffee $i")
        }
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
        if (viewFriend) {
            vm.selectUser(friend)
            settle()
        }
        val view = ComposeView(activity).apply { setParentCompositionContext(recomposer) }
        activity.setContentView(view)
        view.setContent {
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
        fun collect(): Map<String, Rect> {
            // Lay out what arrived since the last pass (the test's own Recomposer composes it;
            // nothing else asks the view for a layout).
            root.view.requestLayout()
            activity.window.decorView.let { d ->
                d.measure(View.MeasureSpec.makeMeasureSpec(d.width, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(d.height, View.MeasureSpec.EXACTLY))
                d.layout(d.left, d.top, d.right, d.bottom)
            }
            val out = mutableMapOf<String, Rect>()
            fun walk(n: SemanticsNode) {
                // Unclipped: boundsInRoot clips to the viewport, and most cards are below the fold.
                n.config.getOrNull(SemanticsProperties.TestTag)?.let { if (it !in out) out[it] = Rect(n.positionInRoot, n.size.toSize()) }
                n.children.forEach(::walk)
            }
            walk(root.semanticsOwner.unmergedRootSemanticsNode)
            return out
        }
        // The weight goal arrives by its own fetch (PlanCard's LaunchedEffect), after the
        // day: on your own day wait for it, so a slow runner does not read the page early.
        var out = collect()
        repeat(10) {
            if (viewFriend || "plan-card" in out) return@repeat
            settle()
            out = collect()
        }
        settle()
        out = collect()
        lastPlanCalls = fake.plan.calls("plan").size
        return out
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `the sections follow the default order, the weight goal right under the weight card`() {
        val b = bounds(entries = 0)
        val order = listOf("today-summary", "entries-card", "todos-card", "weight-card", "plan-card", "note-card", "timeline")
        for (tag in order) assertTrue("$tag is on screen (plan fetched $lastPlanCalls x): ${b.keys}", tag in b)
        // In composition order (the tree walk is depth first, so cards come in the order the
        // scroll column holds them): exactly this sequence, so nothing sits between the weight
        // card and its goal. Positions are not used here: a card that arrives after the first
        // layout (the goal, by its own fetch) is composed before Robolectric lays it out.
        assertEquals(order, b.keys.filter { it in order })
    }

    @Test
    fun `an empty day's entries card is no taller than one with a single entry`() {
        val empty = bounds(entries = 0)
        assertTrue(empty.keys.toString(), "entries-empty" in empty && "empty-add" in empty)
        val one = bounds(entries = 1)
        assertTrue(one.keys.toString(), "entry-row-5" in one)
        val emptyHeight = empty.getValue("entries-card").height
        val oneHeight = one.getValue("entries-card").height
        assertTrue("empty $emptyHeight px vs one entry $oneHeight px", emptyHeight <= oneHeight)
    }

    @Test
    fun `a friend's day has the weight card without your weight goal`() {
        val b = bounds(entries = 0, viewFriend = true)
        assertTrue(b.keys.toString(), "weight-card" in b && "empty-friend" in b)
        assertFalse(b.keys.toString(), "plan-card" in b)
    }

    private val custom = listOf(
        TodaySectionSetting("timeline", true), TodaySectionSetting("weight", false), TodaySectionSetting("entries", true),
        TodaySectionSetting("nutrition", true), TodaySectionSetting("notes", true), TodaySectionSetting("todos", true),
    )
    private val cards = listOf("today-summary", "entries-card", "todos-card", "weight-card", "plan-card", "note-card", "timeline")

    // Settings → Today page: the screen follows the account's order and leaves hidden sections out.
    @Test
    fun `the sections follow the account's order, a hidden one left out`() {
        val b = bounds(entries = 0, sections = custom)
        assertEquals(listOf("timeline", "entries-card", "today-summary", "note-card", "todos-card"), b.keys.filter { it in cards })
    }

    @Test
    fun `a friend's day keeps your order and your hidden weight`() {
        val b = bounds(entries = 0, viewFriend = true, sections = custom)
        // Kim shares nutrition and weight only: no todos or note; weight is hidden by your setting.
        assertEquals(listOf("timeline", "entries-card", "today-summary"), b.keys.filter { it in cards })
    }
}
