package to.schauer.schautrack.e2e

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * L5's flow (two accounts): A invites B; B accepts; A shares weight; B sees
 * "Shared with you: Weight" (Today's friend view is L1's); A unlinks; A sets
 * an AI provider (then clears it); Report an Issue launches the browser with
 * a body free of the account email; the tour replay lands on Today.
 *
 * Extra instrumentation arguments: `friendEmail`, `friendPassword` (account B).
 * Both accounts start with no link between them (the runner deletes it).
 */
@RunWith(AndroidJUnit4::class)
class SharingFlow : E2eBase() {
    private val friendEmail: String = args.getString("friendEmail").orEmpty()
    private val friendPassword: String = args.getString("friendPassword").orEmpty()

    private fun tagPrefix(p: String) = SemanticsMatcher("testTag starts with $p") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith(p) == true
    }

    private fun waitForPrefix(p: String, timeoutMs: Long = 30_000) =
        compose.waitUntil(timeoutMs) { compose.onAllNodes(tagPrefix(p)).fetchSemanticsNodes().isNotEmpty() }

    private fun waitGone(p: String, timeoutMs: Long = 30_000) =
        compose.waitUntil(timeoutMs) { compose.onAllNodes(tagPrefix(p)).fetchSemanticsNodes().isEmpty() }

    /** Settings, scrolled to [group] through its chip; waits for the section's own tag. */
    private fun openSettings(group: String, sectionTag: String) {
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("settings-screen")
        compose.onNodeWithTag("settings-chip-$group").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        waitForTag(sectionTag)
        compose.waitForIdle()
    }

    /** Settings → Goals & tracking → the saved-foods card's "Manage saved foods" sheet. */
    private fun openSavedFoods() {
        openSettings("goals", "settings-saved-foods")
        compose.onNodeWithTag("saved-foods-manage").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        waitForTag("saved-foods-sheet")
    }

    private fun closeSheet(tag: String) {
        compose.onNodeWithTag("sheet-close").performSemanticsAction(SemanticsActions.OnClick)
        waitGone(tag)
    }

    private fun toggleState(tag: String): ToggleableState? =
        compose.onAllNodes(tagPrefix(tag)).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.ToggleableState)

    private fun shotsOfSettings() {
        openSettings("sharing", "settings-sharing")
        waitForPrefix("link-row-")
        shot("settings-sharing")
        openSettings("ai", "ai-provider")
        shot("settings-ai")
        openSettings("help", "help-report")
        shot("settings-help")
    }

    @Test
    fun sharing() {
        require(friendEmail.isNotEmpty() && friendPassword.isNotEmpty()) { "pass -e friendEmail and -e friendPassword" }
        launch()
        try {
            flow()
        } catch (t: Throwable) {
            shot("failure")
            throw t
        }
    }

    private fun flow() {

        // 0. Round-2 finding 16: A opens Settings → Manage saved foods (A has "A-private-food",
        //    seeded by the runner); after A signs out, B on the same device sees only B's own list.
        login()
        openSavedFoods()
        compose.waitUntil(15_000) { compose.onAllNodesWithText(PRIVATE_FOOD).fetchSemanticsNodes().isNotEmpty() }
        closeSheet("saved-foods-sheet")

        // 1. A invites B.
        openSettings("sharing", "settings-sharing")
        compose.onNodeWithTag("link-email").performScrollTo().performTextReplacement(friendEmail)
        compose.onNodeWithTag("link-email").performImeAction()
        waitForPrefix("link-outgoing-")
        logout()

        // 2. B accepts. First: none of A's saved foods in B's settings.
        login(friendEmail, friendPassword)
        openSavedFoods()
        waitForTag("saved-foods-sheet")
        compose.waitForIdle()
        Thread.sleep(1_500) // the list loads; A's food must not appear in it
        assertTrue("B sees A's saved food", compose.onAllNodesWithText(PRIVATE_FOOD).fetchSemanticsNodes().isEmpty())
        closeSheet("saved-foods-sheet")
        openSettings("sharing", "settings-sharing")
        waitForPrefix("link-accept-")
        compose.onAllNodes(tagPrefix("link-accept-")).onFirst().performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        waitForPrefix("link-row-")
        logout()

        // 3. A shares weight (from whatever the default is to on), then the screenshots in both themes.
        login()
        openSettings("sharing", "settings-sharing")
        waitForPrefix("link-row-")
        if (toggleState("share-toggle-weight") != ToggleableState.On) {
            compose.onAllNodes(tagPrefix("share-toggle-weight")).onFirst().performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        }
        compose.waitUntil(15_000) { toggleState("share-toggle-weight") == ToggleableState.On }
        shotsOfSettings()
        setTheme(Mode.Dark)
        waitForTag("app-shell", 60_000)
        shotsOfSettings()
        setTheme(Mode.Light)
        waitForTag("app-shell", 60_000)
        logout()

        // 4. B sees what A shares (Today's friend view belongs to L1).
        login(friendEmail, friendPassword)
        openSettings("sharing", "settings-sharing")
        waitForTag("shared-with-me-weight")
        logout()

        // 5. A unlinks (confirmed).
        login()
        openSettings("sharing", "settings-sharing")
        waitForPrefix("link-row-")
        compose.onNodeWithTag("link-remove").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        waitForTag("alert-dialog")
        compose.onNodeWithTag("alert-confirm").performSemanticsAction(SemanticsActions.OnClick)
        waitGone("link-row-")

        // 6. AI: pick Claude; it survives the reload the save triggers; then Reset to defaults.
        openSettings("ai", "ai-provider")
        compose.onNodeWithTag("ai-provider").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        compose.onAllNodesWithText("Claude").onFirst().performSemanticsAction(SemanticsActions.OnClick)
        compose.waitUntil(15_000) { compose.onAllNodesWithText("Claude").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("ai-model").performScrollTo().performTextReplacement("claude-test-model")
        compose.onNodeWithTag("ai-model").performImeAction()
        compose.waitUntil(15_000) { compose.onAllNodesWithText("claude-test-model").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("ai-clear").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        compose.waitUntil(15_000) { compose.onAllNodesWithText("claude-test-model").fetchSemanticsNodes().isEmpty() }

        // 7. Report an Issue: a browser VIEW intent for the GitHub form, without the email.
        val seen = arrayOfNulls<Intent>(1)
        val monitor = object : Instrumentation.ActivityMonitor() {
            override fun onStartActivity(intent: Intent): Instrumentation.ActivityResult? {
                if (intent.action != Intent.ACTION_VIEW || intent.data?.scheme != "https") return null
                seen[0] = intent
                return Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null) // blocks the launch
            }
        }
        val instr = InstrumentationRegistry.getInstrumentation()
        instr.addMonitor(monitor)
        try {
            openSettings("help", "help-report")
            compose.onNodeWithTag("report-issue").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
            compose.waitUntil(10_000) { seen[0] != null }
        } finally {
            instr.removeMonitor(monitor)
        }
        val intent = seen[0]
        assertNotNull("Report an Issue launched no browser intent", intent)
        val url = intent!!.dataString.orEmpty()
        assertTrue(url, url.startsWith("https://github.com/schaurian/schautrack/issues/new?"))
        assertTrue(url, url.contains("Android"))
        assertTrue("no email in the public issue: $url", !url.contains(email) && !url.contains(email.replace("@", "%40")))
        assertEquals("a Custom Tab carries the session extra", true, intent.hasExtra("android.support.customtabs.extra.SESSION"))

        // 8. Replaying the tour switches to Today.
        openSettings("help", "replay-tour")
        compose.onNodeWithTag("replay-tour").performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
        waitForTag("today-screen")
        compose.onNodeWithTag("tab-today").assertIsSelected()

        logout()
    }

    companion object {
        /** Seeded for account A only (runner: e2e.sh, SharingFlow). */
        const val PRIVATE_FOOD = "A-private-food"
    }
}
