package to.schauer.schautrack.e2e

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import to.schauer.schautrack.data.Http
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.api.createApis
import to.schauer.schautrack.data.api.createAuthApi

/**
 * Task F: the seams between the lanes, on the real app. Each lane's own flow
 * hosted the other lanes' parts as stubs or in a bare activity; this one goes
 * through Today as a user does: the FAB opens the Add food sheet, an amount
 * sum logs an entry, the entry menu saves it as a food, the todos, note and
 * plan cards sit on Today, and Settings → Help replays the tour on Today.
 *
 * Seeded on the server before the run (w0 scratch `e2e.sh`): the account has
 * finished onboarding, has todos and notes on, one daily todo, no entries
 * today, a weight and an active weight goal.
 */
@RunWith(AndroidJUnit4::class)
class IntegrationFlow : E2eBase() {

    private fun tagPrefix(p: String) = SemanticsMatcher("test tag starts with $p") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith(p) == true
    }

    private fun waitFor(m: SemanticsMatcher, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(m).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun waitGone(m: SemanticsMatcher, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(m).fetchSemanticsNodes().isEmpty() }
    }

    /** Scrolls [n] into view and clicks it through its semantics action, so the FAB cannot take the tap. */
    private fun tap(n: SemanticsNodeInteraction) {
        n.performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
    }

    private fun hideKeyboard() {
        if (device.executeShellCommand("dumpsys input_method").contains("mInputShown=true")) {
            device.pressBack()
            compose.waitForIdle()
        }
    }

    /** The saved foods the server holds for this account, by name (checked over the API, not the UI). */
    private fun savedFoodNames(): List<String> = runBlocking {
        val auth = createAuthApi(server, Http.client)
        check(auth.login(email, password, null) == LoginStep.SignedIn)
        val minted = auth.mintToken("IntegrationFlow check")
        val apis = createApis(Session(server, minted.token, minted.id, email, auth.sessionCookie()), Http.client)
        try { apis.foods.saved().map { it.name } } finally { runCatching { apis.auth.revokeToken(minted.id) } }
    }

    @Test
    fun seams() {
        launch()
        login()
        waitForTag("today-screen")

        // The cards other lanes own sit on the real Today.
        waitForTag("todos-card")
        waitFor(hasText(TODO))
        waitForTag("note-card")
        waitForTag("plan-card")

        // FAB → L2's sheet → an amount sum → the entry on L1's list.
        compose.onNodeWithTag("add-entry").performClick()
        waitForTag("add-food-sheet")
        compose.onNodeWithTag("entry-name").performTextReplacement(ENTRY)
        compose.onNodeWithTag("entry-calories").performTextReplacement("2*150+30")
        compose.onNodeWithTag("entry-calories-preview", useUnmergedTree = true).assertTextContains("= 330")
        hideKeyboard()
        shot("seam-addfood")
        compose.onNodeWithTag("entry-save").performClick() // the sheet's sticky footer
        waitGone(tagPrefix("add-food-sheet"))
        waitFor(hasText(ENTRY))
        waitFor(hasText("330", substring = true) and tagPrefix("entry-kcal"))

        // L1's entry menu → L2's save-as-food; the toast offers the saved-foods view.
        compose.onAllNodes(tagPrefix("entry-actions-")).onFirst().performClick()
        waitFor(tagPrefix("save-food-"))
        compose.onNode(tagPrefix("save-food-")).performClick()
        waitForTag("toast")
        var saved = emptyList<String>()
        for (i in 0 until 10) {
            saved = savedFoodNames()
            if (ENTRY in saved) break
            Thread.sleep(1_000)
        }
        check(ENTRY in saved) { "save-as-food from the entry menu did not reach the server: $saved" }

        // L3's note card: "Add a note" opens the sheet; Save writes it.
        tap(compose.onNodeWithTag("note-edit"))
        waitForTag("note-input")
        compose.onNodeWithTag("note-input").performTextReplacement(NOTE)
        hideKeyboard()
        compose.onNodeWithTag("note-save").performClick()
        waitGone(hasTestTag("note-sheet"))
        waitForTag("note-text")
        shot("seam-today-cards")

        // L5's Help → replay the tour → L1 shows it on Today.
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("settings-screen")
        tap(compose.onNodeWithTag("replay-tour"))
        waitForTag("today-screen")
        waitForTag("welcome-tour")
        compose.onNodeWithTag("welcome-tour-close").performClick()
        waitGone(tagPrefix("welcome-tour"))

        // The note survived leaving Today.
        waitFor(hasText(NOTE))

        setTheme(Mode.Dark)
        waitForTag("today-screen")
        waitFor(hasText(ENTRY))
        shot("seam-today-cards")

        logout()
    }

    companion object {
        const val ENTRY = "Integration soup"
        const val TODO = "Integration stretch"
        const val NOTE = "Integration note"
    }
}
