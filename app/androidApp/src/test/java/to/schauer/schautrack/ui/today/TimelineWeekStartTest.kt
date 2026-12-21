package to.schauer.schautrack.ui.today

import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.util.Locale

/**
 * #816 on Android: the Timeline's strip starts on the account's week_start, not
 * the device region. Robolectric's device locale is en-US (Sunday), so a
 * Saturday strip can only come from /me; Automatic is the positive control.
 * fakeMe's server today is 2026-12-06, a Sunday.
 *
 * The Timeline hands its first day to the view model from a LaunchedEffect, so
 * this goes through the compose test rule (which drives effects to idle): the
 * hand-rolled buildActivity + setContent + looper idling never ran that effect
 * once other Robolectric classes had run in the same JVM.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TimelineWeekStartTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    /** Your own row's day cells, left to right, the view model's first weekday, and a description for failures. */
    private fun strip(weekStart: String?): Triple<List<String>, DayOfWeek, String> {
        val fake = FakeApis()
        val me: Me = fakeMe().let { it.copy(user = it.user.copy(onboardingCompleted = true, weekStart = weekStart)) }
        fake.me.me = me
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        rule.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    val s by vm.state.collectAsState()
                    Timeline(s, vm, onOpenDay = {})
                }
            }
        }
        rule.waitForIdle()
        val cells = mutableListOf<Pair<Float, String>>()
        fun walk(n: SemanticsNode) {
            val tag = n.config.getOrNull(SemanticsProperties.TestTag)
            if (tag != null && tag.startsWith("day-self-")) cells += n.boundsInRoot.left to tag.removePrefix("day-self-")
            n.children.forEach(::walk)
        }
        walk(rule.onNodeWithTag("week-grid-self", useUnmergedTree = true).fetchSemanticsNode())
        val days = cells.sortedBy { it.first }.map { it.second }
        val diag = "me.weekStart=${vm.state.value.me.user.weekStart} days-calls=${fake.days.calls("days")} cells=$days"
        return Triple(days, vm.state.value.firstDay, diag)
    }

    @Test
    fun `a Saturday week start draws the strip from Saturday`() {
        val (days, first, diag) = strip("saturday")
        assertEquals(diag, DayOfWeek.SATURDAY, first)
        assertEquals(diag, (5..11).map { "2026-12-%02d".format(it) }, days)
    }

    @Test
    fun `Automatic follows the device locale`() {
        val (days, first, diag) = strip(null)
        val device = firstWeekday(Locale.getDefault().toLanguageTag())
        assertEquals(diag, device, first)
        assertEquals(diag, weekDates(LocalDate(2026, 12, 6), device, 0).map { it.toString() }, days)
    }
}
