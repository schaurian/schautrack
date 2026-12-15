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
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.DayGoal
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.Days
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * The Today Timeline as the web draws it (option C, multi-goal): a week strip,
 * one ring per goal on each day, every goal's numbers in the day's label, the
 * picked day's goals under the rows with Open day, a legend of the goals, and
 * day cells at least 44dp wide at 360dp.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "en-rUS-w360dp-h800dp-xxhdpi")
class TimelineRingsTest {
    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    private val empty = listOf(
        DayGoal("calories", 0, 2200, "limit", "zero"), DayGoal("protein", 0, 150, "target", "zero"), DayGoal("fat", 0, 70, "limit", "zero"),
    )
    private val days = listOf(
        DayStat("2026-12-09", status = "zero", goals = empty),
        DayStat(
            "2026-12-10", calories = 1930, entryCount = 3, status = "over",
            goals = listOf(DayGoal("calories", 1930, 2200, "limit", "under"), DayGoal("protein", 142, 150, "target", "over"), DayGoal("fat", 75, 70, "limit", "over")),
        ),
        DayStat(
            "2026-12-11", calories = 1100, entryCount = 2, status = "pending",
            goals = listOf(DayGoal("calories", 1100, 2200, "limit", "pending"), DayGoal("protein", 150, 150, "target", "under"), DayGoal("fat", 30, 70, "limit", "pending")),
        ),
    )

    private class Node(val tag: String, val description: String?, val text: String, val widthDp: Float)

    /** Composes Today with the 10th picked and returns every tagged node. */
    private fun compose(): Map<String, Node> {
        val fake = FakeApis()
        val me = fakeMe().let { it.copy(user = it.user.copy(onboardingCompleted = true), server = it.server.copy(today = "2026-12-11")) }
        fake.days.result = Days(days, goal = 2200, threshold = 10)
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
        vm.selectDay(LocalDate.parse("2026-12-10"))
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
        val density = activity.resources.displayMetrics.density
        val out = mutableMapOf<String, Node>()
        fun texts(x: SemanticsNode): List<String> =
            x.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + x.children.flatMap(::texts)
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { tag ->
                out[tag] = Node(
                    tag, n.config.getOrNull(SemanticsProperties.ContentDescription)?.joinToString(""),
                    texts(n).joinToString(""), n.boundsInRoot.width / density,
                )
            }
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
    fun `a week of days, each labelled with every goal's numbers`() {
        val t = compose()
        // Seven days of the week holding the 11th (Dec 10, 11, 12 whichever weekday leads).
        val week = t.keys.filter { it.startsWith("day-self-") }
        assertEquals(t.keys.toString(), 7, week.size)
        assertTrue(week.toString(), listOf("day-self-2026-12-10", "day-self-2026-12-11", "day-self-2026-12-12").all { it in week })
        assertEquals(
            "2026-12-10: over goal, 1,930 kcal of 2,200, Protein 142 of 150 g, Fat 75 of 70 g, Thu, Dec 10",
            t.getValue("day-self-2026-12-10").description,
        )
        assertTrue(t.getValue("day-self-2026-12-12").description!!.startsWith("2026-12-12: upcoming"))
        for (tag in week) assertTrue("$tag is ${t.getValue(tag).widthDp}dp wide", t.getValue(tag).widthDp >= 44f)
    }

    @Test
    fun `the picked day's goals are spelled out with Open day, and the legend names the goals`() {
        val t = compose()
        assertEquals("Protein 142 / 150 g · Fat 75 / 70 g · 1,930 / 2,200 kcal", t.getValue("timeline-detail-goals").text)
        assertTrue(t.keys.toString(), "open-day" in t)
        assertTrue(t.keys.toString(), listOf("legend-calories", "legend-protein", "legend-fat", "legend-over").all { it in t })
        assertTrue(t.keys.toString(), "legend-carbs" !in t)
        // Settled logged days before today: only the 10th, over on fat.
        assertEquals("avg 1,930 · 0 of 1 on goal", t.getValue("week-summary-self").text)
    }
}
