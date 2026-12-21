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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration
import java.util.Locale

/**
 * #816 on Android: the Timeline's strip starts on the account's week_start, not
 * the device region. Robolectric's device locale is en-US (Sunday), so a
 * Saturday strip can only come from /me; Automatic is the positive control.
 * fakeMe's server today is 2026-12-06, a Sunday.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TimelineWeekStartTest {
    @get:Rule val main = MainDispatcherRule()

    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    /** The dates of your own row's day cells, left to right, and the view model's first weekday. */
    private fun strip(weekStart: String?): Pair<List<String>, DayOfWeek> {
        val fake = FakeApis()
        val me: Me = fakeMe().let { it.copy(user = it.user.copy(onboardingCompleted = true, weekStart = weekStart)) }
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
        activity.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    // The Timeline on its own: TodayScreen gates it on the day having loaded, which made
                    // this test depend on background work finishing within the fake clock's settle.
                    val s by vm.state.collectAsState()
                    Timeline(s, vm, onOpenDay = {})
                }
            }
        }
        // The Timeline hands its first day to the view model from a LaunchedEffect; under a busy
        // test JVM that can take longer than the fake clock's settle, so idle in real time too.
        val want = resolveFirstDay(weekStart, Locale.getDefault().toLanguageTag())
        for (attempt in 0 until 100) {
            settle()
            if (vm.state.value.firstDay == want) break
            Thread.sleep(50)
        }
        settle()
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val grid = mutableListOf<SemanticsNode>()
        fun walk(n: SemanticsNode) {
            if (n.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("week-grid-") == true) grid += n
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        val days = mutableListOf<Pair<Float, String>>()
        fun cells(n: SemanticsNode) {
            val tag = n.config.getOrNull(SemanticsProperties.TestTag)
            if (tag != null && tag.startsWith("day-")) days += n.boundsInRoot.left to tag.takeLast(10)
            n.children.forEach(::cells)
        }
        cells(grid.firstOrNull() ?: error("no week grid"))
        check(days.size == 7) { "expected 7 day cells, got $days" }
        return days.sortedBy { it.first }.map { it.second } to vm.state.value.firstDay
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `a Saturday week start draws the strip from Saturday`() {
        val (days, first) = strip("saturday")
        assertEquals(DayOfWeek.SATURDAY, first)
        assertEquals((5..11).map { "2026-12-%02d".format(it) }, days)
    }

    @Test
    fun `Automatic follows the device locale`() {
        val (days, first) = strip(null)
        val device = firstWeekday(Locale.getDefault().toLanguageTag())
        assertEquals(device, first)
        assertEquals(weekDates(LocalDate(2026, 12, 6), device, 0).map { it.toString() }, days)
    }
}
