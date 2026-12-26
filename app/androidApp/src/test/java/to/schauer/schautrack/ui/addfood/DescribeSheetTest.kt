package to.schauer.schautrack.ui.addfood

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.AiUsage
import to.schauer.schautrack.data.model.Estimate
import to.schauer.schautrack.data.model.EstimateItem
import to.schauer.schautrack.data.model.MacroSet
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * The Describe view in the real Add food sheet: the tile, the dictation field,
 * the consent step, item review with grams and Remove, and Use filling the form.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DescribeSheetTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    private fun me(ai: AiUsage = AiUsage(usedToday = 0, dailyLimit = null, remaining = null), version: String = "2.12.0"): Me = fakeMe().let {
        it.copy(
            user = it.user.copy(ai = ai, enabled = MacroSet(calories = true, protein = true, carbs = false, fat = false, fiber = false, sugar = false)),
            token = it.token.copy(scopes = listOf("entries:write", "foods:write", "ai:estimate")),
            server = it.server.copy(version = version, features = it.server.features.copy(aiEstimate = true)),
        )
    }

    private fun show(fake: FakeApis, me: Me) {
        rule.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    AddFoodSheet(fake.apis, me, NavState(), me.server.today, onDismiss = {}, onSaved = {}, onSessionExpired = {})
                }
            }
        }
        idle()
    }

    private fun idle() {
        repeat(10) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        rule.waitForIdle()
    }

    private fun text(tag: String): String {
        fun texts(n: SemanticsNode): List<String> =
            n.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + n.children.flatMap(::texts)
        return texts(rule.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode()).joinToString("|")
    }

    private fun editText(tag: String): String =
        rule.onNodeWithTag(tag).fetchSemanticsNode().config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    @Test
    fun `describe, correct the grams, remove an item and use the totals`() {
        val fake = FakeApis()
        fake.foods.describeResult = Estimate(
            "Eggs on toast", 255, "medium", emptyMap(),
            listOf(
                EstimateItem("Eggs", 100.0, 155.0, mapOf(Metric.Protein to 13.0)),
                EstimateItem("Rye toast", 40.0, 100.0, mapOf(Metric.Protein to 3.4)),
            ),
        )
        show(fake, me())
        rule.onNodeWithTag("add-food-describe").performClick()
        idle()
        rule.onNodeWithTag("describe-estimate").assertIsNotEnabled()
        rule.onNodeWithTag("describe-text").performTextInput("two eggs and rye toast")
        idle()
        assertEquals("22/1000", text("describe-count"))
        rule.onNodeWithTag("describe-estimate").performScrollTo().performClick()
        idle()
        assertEquals("two eggs and rye toast", fake.foods.calls("describe").single().args[0])

        assertTrue(text("describe-total").startsWith("Total: 255 kcal"))
        rule.onNodeWithTag("describe-grams-0").performTextReplacement("200")
        idle()
        assertEquals("310 kcal", text("describe-item-kcal-0"))
        assertEquals("Total: 410 kcal|Protein 29 g", text("describe-total"))
        rule.onNodeWithTag("describe-remove-1").performClick()
        idle()
        rule.onAllNodesWithTag("describe-item-1").assertCountEquals(0)
        assertEquals("Total: 310 kcal|Protein 26 g", text("describe-total"))

        rule.onNodeWithTag("describe-use").performScrollTo().performClick()
        idle()
        assertEquals("310", editText("entry-calories"))
        assertEquals("26", editText("entry-protein"))
        assertEquals("Eggs", editText("entry-name"))
    }

    @Test
    fun `the consent step comes first and names both photos and descriptions`() {
        val fake = FakeApis()
        show(fake, me(ai = AiUsage(dailyLimit = null, remaining = null, provider = "OpenAI", photoConsent = false)))
        rule.onNodeWithTag("add-food-describe").performClick()
        idle()
        assertTrue(text("ai-describe-consent").contains("Your food photos and descriptions will be sent to OpenAI"))
        rule.onAllNodesWithTag("describe-text").assertCountEquals(0)
    }

    @Test
    fun `an older server has no Describe tile`() {
        show(FakeApis(), me(version = "2.11.4"))
        rule.onNodeWithTag("add-food-photo").assertExists()
        rule.onAllNodesWithTag("add-food-describe").assertCountEquals(0)
    }
}
