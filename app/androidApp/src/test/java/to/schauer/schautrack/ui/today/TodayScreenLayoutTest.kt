package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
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

    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    /** Composes TodayScreen with fakes and returns the bounds of every tagged node (first one per tag). */
    private fun bounds(entries: Int, viewFriend: Boolean = false): Map<String, Rect> {
        val fake = FakeApis()
        val me = me()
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
        fun collect(): Map<String, Rect> {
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
        if (viewFriend) { settle(); out = collect() }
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
        val tops = order.map { b.getValue(it).top }
        assertEquals("top to bottom in this order: ${order.zip(tops)}", tops.sorted(), tops)
        // Nothing between the weight card and the goal: no other section starts in the gap.
        val gap = b.getValue("weight-card").bottom..b.getValue("plan-card").top
        val between = order.filter { it != "weight-card" && it != "plan-card" && b.getValue(it).top in gap }
        assertTrue("sections between weight and its goal: $between", between.isEmpty())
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
}
