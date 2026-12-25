package to.schauer.schautrack.ui.today

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsNotFocused
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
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
 * each is a chip that opens the edit sheet on its own field; the row menu has
 * no Edit. Entry 6 has no macros at all; entry 5 has protein only.
 *
 * Compose's test rule, not a hand-rolled walk of the activity's views: the
 * menu and the sheet are windows of their own, and after a tap only the rule's
 * own recomposer reliably brought them up in the full unit suite.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class EntryRowMacrosTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    private val friend = 99L

    private fun show(viewFriend: Boolean = false, autoCalc: Boolean = false) {
        val fake = FakeApis()
        val me: Me = fakeMe().let {
            // Calories, protein, carbs, fat and fiber on; sugar off.
            it.copy(
                user = it.user.copy(onboardingCompleted = true, enabled = MacroSet(true, true, true, true, true, false)),
                features = it.features.copy(autoCalcCalories = autoCalc),
            )
        }
        fake.links.links = Links(listOf(Link(userId = friend, email = "kim@example.org", sharesWithMe = Shares(nutrition = true), macrosEnabled = mapOf("calories" to true, "protein" to true, "carbs" to true))))
        fake.entries.entries += Entry(id = 5, date = me.server.today, calories = 120, name = "Shake", macros = Macros(protein = 30))
        fake.entries.entries += Entry(id = 6, date = me.server.today, calories = 0, name = "Water", macros = Macros())
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        idle()
        if (viewFriend) {
            vm.selectUser(friend)
            idle()
        }
        rule.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    TodayScreen(
                        fake.apis, me, NavState(), MutableSharedFlow<ServerEvent>(), TourController(),
                        onMeChanged = {}, onSessionExpired = {}, viewModel = vm,
                    )
                }
            }
        }
        rule.waitForIdle()
    }

    private fun idle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    /** The text under a node, unmerged: "C–" for the carbs chip of an entry without carbs. */
    private fun text(tag: String): String {
        fun texts(n: SemanticsNode): List<String> =
            n.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + n.children.flatMap(::texts)
        return texts(rule.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode()).joinToString("")
    }

    private fun tagStartsWith(prefix: String) = SemanticsMatcher("tag starts with $prefix") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith(prefix) == true
    }

    @Test
    fun `an entry without macros shows every tracked macro as a dash`() {
        show()
        for (k in listOf("protein", "carbs", "fat", "fiber")) {
            assertEquals("$k is a dash", true, text("entry-macro-6-$k").endsWith("–"))
        }
        rule.onAllNodesWithTag("entry-macro-6-sugar").assertCountEquals(0)
        // Fiber is "Fi", as on the web: it used to take the label's first letter, "F", like fat.
        assertEquals("Fi–", text("entry-macro-6-fiber"))
        assertEquals("F–", text("entry-macro-6-fat"))
        assertEquals("P30", text("entry-macro-5-protein"))
        assertEquals("C–", text("entry-macro-5-carbs"))
        val described = rule.onNodeWithTag("entry-macro-6-protein").fetchSemanticsNode().config.getOrNull(SemanticsProperties.ContentDescription)
        assertEquals(listOf("Protein –"), described)
    }

    /** The letters are the UI language's, as on the web: German carbs are "KH", fiber "B". */
    @Test
    @Config(qualifiers = "de")
    fun `the macro letters follow the UI language`() {
        show()
        assertEquals("KH–", text("entry-macro-5-carbs"))
        assertEquals("B–", text("entry-macro-6-fiber"))
        assertEquals("P30", text("entry-macro-5-protein"))
    }

    @Test
    fun `tapping a macro chip opens the edit sheet on that macro`() {
        show()
        rule.onAllNodesWithTag("entry-edit-sheet").assertCountEquals(0)
        rule.onNodeWithTag("entry-macro-6-carbs").performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("entry-edit-sheet").assertExists()
        rule.onNodeWithTag("entry-edit-carbs").assertIsFocused()
        rule.onNodeWithTag("entry-edit-protein").assertIsNotFocused()
    }

    @Test
    fun `tapping the kcal opens the edit sheet on Calories`() {
        show()
        rule.onAllNodesWithTag("entry-kcal").onFirst().performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("entry-edit-sheet").assertExists()
        rule.onNodeWithTag("entry-edit-kcal").assertIsFocused()
        rule.onNodeWithTag("entry-edit-protein").assertIsNotFocused()
    }

    // Under auto-calc the server works out the calories of an entry with protein, carbs or fat:
    // its sheet has no kcal field, so the tap opens it with nothing focused. Rows are newest
    // first: [0] is "Water" (no macros), [1] is "Shake" (30 g protein).
    @Test
    fun `under auto-calc a kcal tap on an entry with protein opens the sheet without focusing a field`() {
        show(autoCalc = true)
        rule.onAllNodesWithTag("entry-kcal")[1].performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("entry-edit-sheet").assertExists()
        rule.onAllNodesWithTag("entry-edit-kcal").assertCountEquals(0)
        rule.onNodeWithTag("entry-edit-name").assertIsNotFocused()
        rule.onNodeWithTag("entry-edit-protein").assertIsNotFocused()
    }

    // #896/#899: an entry without protein, carbs or fat keeps the calories it was given, so they can be corrected.
    @Test
    fun `under auto-calc an entry without protein, carbs or fat keeps an editable kcal field`() {
        show(autoCalc = true)
        rule.onAllNodesWithTag("entry-kcal")[0].performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("entry-edit-sheet").assertExists()
        rule.onNodeWithTag("entry-edit-kcal").assertExists()
    }

    @Test
    fun `the row menu has no Edit item`() {
        show()
        rule.onNodeWithTag("entry-actions-6").performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("delete-entry-6").assertExists()
        rule.onNodeWithTag("save-food-6").assertExists()
        rule.onAllNodes(tagStartsWith("edit-entry-")).assertCountEquals(0)
    }

    @Test
    fun `a friend's empty macros are dashes that are not tap targets`() {
        show(viewFriend = true)
        assertEquals("C–", text("entry-macro-6-carbs"))
        val carbs = rule.onNodeWithTag("entry-macro-6-carbs").fetchSemanticsNode()
        assertNull("not clickable in a friend's view", carbs.config.getOrNull(SemanticsActions.OnClick))
        rule.onAllNodesWithTag("entry-macro-6-fat").assertCountEquals(0)
    }
}
