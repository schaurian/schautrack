package to.schauer.schautrack.e2e

import to.schauer.schautrack.resources.*
import android.content.res.Configuration
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale

/**
 * L4's flow (plan: "set a macro goal with target mode …; set metrics and a
 * goal, apply the budget, and see the goal change; switch to lb and back;
 * pick Graphite"). The account must start with no goal, no metrics and at
 * least two weigh-ins (seeded by SQL before the run: a goal PUT answers 409
 * without a weight, and Today's weight row is L1's).
 *
 * Today is still A3's stub on this base, so "see the Today pill / goal
 * change" is checked where the value shows today: Settings → Goals after a
 * cold start (the server's value, not the form's) and the Plan budget card.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class PlanGoalsFlow : E2eBase() {

    private val weightRow = SemanticsMatcher("weight-row-*") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("weight-row-") == true
    }

    private fun s(id: org.jetbrains.compose.resources.StringResource, vararg args: Any) =
        kotlinx.coroutines.runBlocking { org.jetbrains.compose.resources.getString(id, *args) }

    private fun tab(name: String, screen: String) {
        compose.onNodeWithTag("tab-$name").performClick()
        waitForTag(screen)
    }

    private fun waitText(text: String, timeoutMs: Long = 20_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun pickOption(selectTag: String, option: String) {
        compose.onNodeWithTag(selectTag).performScrollTo().performClick()
        compose.waitUntil(10_000) { compose.onAllNodes(hasText(option)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(option).performClick()
        compose.waitForIdle()
    }

    /** Closes the activity and opens it again: a fresh ViewModel store, so what shows came from the server. */
    private fun coldStart() {
        scenario.close()
        launch()
        waitForTag("app-shell", 60_000)
    }

    @Test
    fun planAndGoals() {
        launch()
        login()

        // ---- Settings → Goals & tracking: protein 140 g as a target, autosaved.
        tab("settings", "settings-screen")
        waitForTag("macro-goal-protein")
        compose.onNodeWithTag("macro-switch-protein").performScrollTo().performClick()
        compose.onNodeWithTag("macro-goal-protein").performScrollTo().performTextReplacement("140")
        compose.onNodeWithTag("macro-mode-protein-target").performScrollTo().performClick()
        Thread.sleep(2_500) // the 1 s autosave, plus the round trip
        coldStart()
        tab("settings", "settings-screen")
        waitForTag("macro-goal-protein")
        compose.onNodeWithTag("macro-goal-protein").performScrollTo().assertTextContains("140")
        compose.onNodeWithTag("macro-mode-protein-target").assertIsSelected()
        compose.onNodeWithTag("macro-settings-card").performScrollTo()
        shot("settings-goals")

        // ---- Plan: details, then a goal (both in sheets), then the budget.
        tab("plan", "plan-screen")
        waitForTag("plan-setup-card")
        shot("plan-setup")
        compose.onNodeWithTag("plan-details-edit").performScrollTo().performClick()
        waitForTag("plan-details-sheet")
        compose.onNodeWithTag("metrics-height").performTextReplacement("180")
        compose.onNodeWithTag("metrics-birth-year").performTextReplacement("1990")
        pickOption("metrics-sex", s(Res.string.dashboard__plan_metricsform_sexmale))
        pickOption("metrics-activity", s(Res.string.dashboard__plan_metricsform_activity_moderate))
        compose.onNodeWithTag("plan-details-save").performClick()
        compose.waitUntil(20_000) { compose.onAllNodes(androidx.compose.ui.test.hasTestTag("plan-details-sheet")).fetchSemanticsNodes().isEmpty() }

        compose.onNodeWithTag("plan-goal-edit").performScrollTo().performClick()
        waitForTag("plan-goal-sheet")
        compose.onNodeWithTag("goal-target-weight").performTextReplacement("75")
        compose.onNodeWithTag("goal-pace-rate").performClick()
        compose.onNodeWithTag("goal-rate").performTextReplacement("0.5")
        shot("plan-goal-sheet")
        compose.onNodeWithTag("plan-goal-save").performClick()
        waitForTag("plan-budget", 30_000)
        compose.onNodeWithTag("plan-goal-target").assertTextContains("75", substring = true)

        val budget = compose.onNodeWithTag("plan-budget-kcal").fetchSemanticsNode()
            .config[SemanticsProperties.Text].first().text.substringBefore(' ').trim()
        compose.onNodeWithTag("plan-apply-budget").performScrollTo().performClick()
        // The current-goal line is already there (the old goal) before the apply lands: wait for
        // its text, not its tag, or the assertion races the round trip.
        compose.waitUntil(30_000) {
            compose.onAllNodes(androidx.compose.ui.test.hasTestTag("plan-current-goal") and
                androidx.compose.ui.test.hasText(budget, substring = true)).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithTag("plan-status").performScrollTo()
        shot("plan")

        // Settings shows the applied calorie goal (the server's value after a cold start).
        coldStart()
        tab("settings", "settings-screen")
        waitForTag("macro-goal-calories")
        compose.onNodeWithTag("macro-goal-calories").performScrollTo().assertTextContains(budget)

        // ---- Weight history.
        tab("plan", "plan-screen")
        compose.onNodeWithTag("plan-history").performScrollTo().performClick()
        waitForTag("weight-history")
        compose.waitUntil(20_000) {
            compose.onAllNodes(weightRow).fetchSemanticsNodes().size >= 2
        }
        shot("weight-history")
        device.pressBack()
        waitForTag("plan-screen")

        // ---- Preferences: lb and back, Graphite, the language.
        tab("settings", "settings-screen")
        compose.onNodeWithTag("settings-chip-preferences").performClick()
        waitForTag("pref-weight-unit")
        pickOption("pref-weight-unit", s(Res.string.settings__preferences_weightunit_lb))
        waitText(s(Res.string.settings__preferences_weightunit_lb))
        tab("plan", "plan-screen")
        waitForTag("plan-current-weight")
        compose.waitUntil(20_000) {
            compose.onAllNodes(hasText(" lb", substring = true)).fetchSemanticsNodes().isNotEmpty()
        }
        tab("settings", "settings-screen")
        compose.onNodeWithTag("settings-chip-preferences").performClick()
        pickOption("pref-weight-unit", s(Res.string.settings__preferences_weightunit_kg))
        compose.onNodeWithTag("pref-dark-base-Graphite").performScrollTo().performClick()
        compose.onNodeWithTag("pref-dark-base-Graphite").assertIsSelected()
        compose.onNodeWithTag("theme-settings-card").performScrollTo()
        shot("settings-preferences")

        // Language: Deutsch relabels the app (per-app locale), Automatic returns to the device's.
        pickOption("pref-language", "Deutsch")
        // The German catalogue's common.nav.settings (composeResources/values-de/strings_web.xml).
        val deSettings = "Einstellungen"
        waitText(deSettings, 30_000)
        // The locale change recreates the activity; navigation survives it (still on Settings, review round 1).
        waitForTag("app-shell", 60_000)
        waitForTag("settings-screen")
        compose.onNodeWithTag("settings-chip-preferences").performClick()
        waitForTag("pref-language")
        // "Automatic (device language)" is app-only wording (English in every locale).
        pickOption("pref-language", s(Res.string.app_language_automatic))
        compose.waitUntil(30_000) {
            compose.onAllNodes(hasText(deSettings)).fetchSemanticsNodes().isEmpty()
        }
        waitForTag("app-shell", 60_000)

        // ---- Dark: the same screens.
        setTheme(Mode.Dark)
        waitForTag("app-shell", 60_000)
        tab("settings", "settings-screen")
        compose.onNodeWithTag("macro-settings-card").performScrollTo()
        shot("settings-goals")
        compose.onNodeWithTag("settings-chip-preferences").performClick()
        compose.onNodeWithTag("theme-settings-card").performScrollTo()
        shot("settings-preferences")
        tab("plan", "plan-screen")
        waitForTag("plan-status")
        shot("plan")
        compose.onNodeWithTag("plan-goal-edit").performScrollTo().performClick()
        waitForTag("plan-goal-sheet")
        shot("plan-goal-sheet")
        device.pressBack()
        compose.onNodeWithTag("plan-history").performScrollTo().performClick()
        waitForTag("weight-history")
        shot("weight-history")
        device.pressBack()

        logout()
    }
}
