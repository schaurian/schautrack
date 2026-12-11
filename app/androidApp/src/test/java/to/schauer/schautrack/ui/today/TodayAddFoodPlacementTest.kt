package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Add food covers nothing on first open. A floating button over the scrolling
 * page sat on whatever card control reached the corner (Add weight on a new
 * account, a todo checkbox on a full one); round 1 only proved the end of the
 * page was clear. Checked at rest (scroll 0) on a phone-sized screen, for an
 * empty day and a full one: the Add food node intersects no other control.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w390dp-h844dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class TodayAddFoodPlacementTest {

    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    private data class Control(val label: String, val bounds: Rect)

    /** Composes Today at rest and returns Add food's bounds and every other clickable/toggleable control's. */
    private fun layout(full: Boolean): Pair<Rect, List<Control>> {
        val fake = FakeApis()
        val base = fakeMe()
        val me = base.copy(user = base.user.copy(onboardingCompleted = true))
        if (full) {
            fake.entries.entries += Entry(id = 5, date = me.server.today, calories = 420, name = "Soup")
            fake.todos.dayResult = (1L..12L).map { TodoDayItem(it, "Todo $it") }
        }
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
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
        var add: Rect? = null
        val controls = mutableListOf<Control>()
        val screen = Rect(0f, 0f, activity.window.decorView.width.toFloat(), activity.window.decorView.height.toFloat())
        fun walk(n: SemanticsNode, insideAdd: Boolean) {
            val tag = n.config.getOrNull(SemanticsProperties.TestTag)
            val isAdd = tag == "add-entry"
            if (isAdd) add = n.boundsInRoot
            val actionable = n.config.getOrNull(SemanticsActions.OnClick) != null || n.config.getOrNull(SemanticsProperties.ToggleableState) != null
            if (actionable && !isAdd && !insideAdd) {
                val b = n.boundsInRoot
                // Only what is on screen at rest; the scrolled-away rest cannot be covered.
                if (b.width > 0f && b.height > 0f && b.overlaps(screen)) {
                    controls += Control(tag ?: n.config.getOrNull(SemanticsProperties.ContentDescription)?.joinToString() ?: n.config.getOrNull(SemanticsProperties.Text)?.joinToString() ?: "#${n.id}", b)
                }
            }
            n.children.forEach { walk(it, insideAdd || isAdd) }
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode, false)
        return (add ?: error("no add-entry on your own day")) to controls
    }

    private fun assertCoversNothing(full: Boolean) {
        val (add, controls) = layout(full)
        assertTrue("Add food has a size: $add", add.width > 40f && add.height > 40f)
        val under = controls.filter { it.bounds.overlaps(add) }
        assertEquals("controls under Add food at rest (full=$full)", emptyList<String>(), under.map { "${it.label} ${it.bounds}" })
    }

    @Test
    fun `on a new account's empty day Add food covers no control`() = assertCoversNothing(full = false)

    @Test
    fun `on a full day Add food covers no todo checkbox or card control`() {
        val (_, controls) = layout(full = true)
        assertTrue("sanity: the todo checkboxes are composed (${controls.size} controls)", controls.size >= 10)
        assertCoversNothing(full = true)
    }
}
