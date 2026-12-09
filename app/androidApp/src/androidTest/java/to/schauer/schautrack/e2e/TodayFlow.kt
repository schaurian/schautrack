package to.schauer.schautrack.e2e

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isPopup
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith

/**
 * L1's flow (plan, Task L1 "E"): the tour on first run, then edit, delete and
 * Undo an entry, the timeline at 30 days and a tapped dot, a linked
 * account's read-only day, and a weight with body fat.
 *
 * Seeded on the server before the run (w0 scratch `seed-l1.sh`): the account
 * has not finished onboarding, has "Seeded oats" today, and is linked to
 * [friend], who shares nutrition and weight and logged "Friend lunch" today.
 */
@RunWith(AndroidJUnit4::class)
class TodayFlow : E2eBase() {
    private val friend: String = args.getString("friend") ?: "parity-l1-friend@test.local"
    /** The picker names an unlabelled link by the email's local part. */
    private val friendName: String = friend.substringBefore('@')

    private fun tagPrefix(p: String) = SemanticsMatcher("test tag starts with $p") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith(p) == true
    }

    private fun waitFor(m: SemanticsMatcher, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(m).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun waitGone(m: SemanticsMatcher, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(m).fetchSemanticsNodes().isEmpty() }
    }

    /** Scrolls [n] into view and clicks it through its semantics action, so the FAB floating over the page's lower right cannot take the tap. */
    private fun tap(n: SemanticsNodeInteraction) {
        n.performScrollTo().performSemanticsAction(SemanticsActions.OnClick)
    }

    private fun gone(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isEmpty()

    @Test
    fun today() {
        // The tour opens by itself for an account that never finished it: shoot it in both themes.
        setTheme(Mode.Dark)
        launch()
        login()
        waitForTag("welcome-tour")
        shot("tour")
        setTheme(Mode.Light)
        waitForTag("welcome-tour")
        shot("tour")
        repeat(4) { compose.onNodeWithTag("welcome-tour-next").performClick() }
        compose.onNodeWithTag("welcome-tour-next").performClick() // "Start tracking"
        waitGone(tagPrefix("welcome-tour"))

        // Edit the seeded entry's name in the sheet.
        waitFor(hasText("Seeded oats"))
        shot("today")
        compose.onAllNodesWithTag("entry-row-name").onFirst().performClick()
        waitForTag("entry-edit-name")
        compose.onNodeWithTag("entry-edit-name").performTextReplacement("Edited oats")
        // Calories take an expression and a negative value, as the web's inline edit does.
        compose.onNodeWithTag("entry-edit-kcal").performTextReplacement("-2*150")
        waitFor(hasText("= -300", substring = true))
        compose.onNodeWithTag("entry-edit-save").performClick()
        waitFor(hasText("Edited oats"))
        waitFor(hasTestTag("entry-kcal") and hasText("-300 kcal", substring = true))

        // Delete from the row menu, then Undo from the toast.
        compose.onAllNodes(tagPrefix("entry-actions-")).onFirst().performClick()
        waitFor(tagPrefix("delete-entry-"))
        compose.onNode(tagPrefix("delete-entry-")).performClick()
        waitGone(hasText("Edited oats"))
        waitForTag("toast-action")
        compose.onNodeWithTag("toast-action").performClick()
        waitFor(hasText("Edited oats"))

        // Timeline: open it, switch to 30 days, tap your oldest dot (dots run newest first).
        tap(compose.onNodeWithTag("timeline-toggle"))
        waitForTag("range-30")
        tap(compose.onNodeWithTag("range-30"))
        try {
            compose.waitUntil(30_000) { compose.onAllNodes(tagPrefix("dot-self-")).fetchSemanticsNodes().size == 30 }
        } catch (e: Throwable) {
            shot("debug-timeline")
            val seen = (compose.onAllNodes(tagPrefix("dot-")).fetchSemanticsNodes() + compose.onAllNodes(tagPrefix("share-card-")).fetchSemanticsNodes())
                .mapNotNull { it.config.getOrNull(SemanticsProperties.TestTag) }
            throw AssertionError("timeline after range 30: ${seen.size} tags ${seen.take(40)}", e)
        }
        shot("timeline")
        tap(compose.onAllNodes(tagPrefix("dot-self-")).onLast())
        waitForTag("back-to-today")
        // That day has nothing logged: the web's empty day.
        waitForTag("empty-add")
        compose.onNodeWithTag("entries-card").performScrollTo()
        shot("today-empty")
        compose.onNodeWithTag("back-to-today").performClick()
        compose.waitUntil(10_000) { gone("back-to-today") }

        // A linked account's day: read-only, no Add food, their entry shown.
        compose.onNodeWithTag("view-switcher").performClick()
        compose.onNode(hasText(friendName) and hasAnyAncestor(isPopup())).performClick()
        waitForTag("read-only-badge")
        waitFor(hasText("Friend lunch"))
        check(gone("add-entry")) { "Add food must not show on a linked account's day" }
        check(compose.onAllNodes(tagPrefix("entry-actions-")).fetchSemanticsNodes().isEmpty()) { "no entry actions on a linked day" }
        shot("today-friend")
        compose.onNodeWithTag("back-to-me").performClick()
        compose.waitUntil(10_000) { gone("read-only-badge") }
        waitForTag("add-entry")

        // Weight with body fat.
        tap(compose.onNodeWithTag("weight-edit"))
        waitForTag("weight-input")
        compose.onNodeWithTag("weight-input").performTextReplacement("72.5")
        compose.onNodeWithTag("body-fat-input").performTextReplacement("18.5")
        compose.onNodeWithTag("weight-save").performClick()
        waitFor(hasText("72.5", substring = true) and tagPrefix("weight-value"))
        waitFor(hasText("18.5%", substring = true) and tagPrefix("weight-value"))

        // Rows 14 and 36 across configuration changes (round-2 findings 1, 9, 13): with the theme on
        // System, the device's night mode on and off (each recreates the activity) turns the app dark
        // and light, and a change made elsewhere afterwards still arrives live.
        setSystemTheme()
        waitForTag("today-screen")
        try {
            systemNight(true)
            compose.waitUntil(20_000) { backgroundIsDark() }
            systemNight(false)
            compose.waitUntil(20_000) { !backgroundIsDark() }
        } finally {
            systemNight(false)
        }
        waitForTag("today-screen")
        val status = apiPost("entries", """{"calories":111,"name":"Live after night flip"}""")
        check(status in 200..299) { "seeding the live entry answered $status" }
        waitFor(hasText("Live after night flip"), 20_000)

        // Dark: the same screens.
        setTheme(Mode.Dark)
        waitForTag("today-screen")
        waitFor(hasText("Edited oats"))
        // The recreated page keeps its scroll; compare the top of Today, as in light.
        compose.onNodeWithTag("today-summary").performScrollTo()
        shot("today")
        compose.onNodeWithTag("view-switcher").performClick()
        compose.onNode(hasText(friendName) and hasAnyAncestor(isPopup())).performClick()
        waitForTag("read-only-badge")
        waitFor(hasText("Friend lunch"))
        shot("today-friend")
        compose.onNodeWithTag("back-to-me").performClick()
        compose.waitUntil(10_000) { gone("read-only-badge") }
        compose.onNodeWithTag("timeline").performScrollTo()
        if (gone("range-30")) tap(compose.onNodeWithTag("timeline-toggle"))
        waitForTag("range-30")
        compose.onNodeWithTag("range-30").performScrollTo()
        shot("timeline")
        tap(compose.onAllNodes(tagPrefix("dot-self-")).onLast())
        waitForTag("empty-add")
        compose.onNodeWithTag("entries-card").performScrollTo()
        shot("today-empty")

        // The same account signs out and back in within one process (round-2 finding 17):
        // Today loads with the new token instead of failing on the revoked one.
        // Signed out from Account, the next sign-in starts on Today (the web's login lands on the
        // dashboard), not on the Account tab the last session left open: no tab-today tap here.
        logout()
        login()
        waitForTag("today-screen")
        waitFor(hasText("Edited oats"))
        check(gone("error-state")) { "Today failed after signing in again" }
        logout()
    }
}
