package to.schauer.schautrack.e2e

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Not a test: the capture run for the store listing and the website
 * (`scripts/android-shots.sh` runs only this class). Signs in to the seeded
 * demo account (`scripts/demo-seed.ts`), switches to the dark theme and writes
 * `dark-store-*.png` to [SHOTS]; `scripts/store-frames.ts` frames them.
 * Text goes in through semantics, and [hideKeyboard] closes the (light)
 * keyboard before a capture. Skipped unless `-e storeShots true` is passed,
 * so a full `connectedStagingDebugAndroidTest` run against the regular test
 * account never runs it.
 */
@RunWith(AndroidJUnit4::class)
class StoreShotsFlow : E2eBase() {

    private fun scrollTo(tag: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo()
        compose.waitForIdle()
    }

    @Test
    fun capture() {
        assumeTrue("capture run only: pass -e storeShots true", args.getString("storeShots") == "true")
        launch()
        setTheme(Mode.Dark)
        // Sign-in, with a self-hosted address filled in: the "your server" picture.
        waitForTag("login-server")
        compose.onNodeWithTag("login-server").performTextReplacement("https://food.example.org")
        compose.onNodeWithTag("login-email").performTextReplacement("sam@example.org")
        compose.onNodeWithTag("login-password").performTextReplacement("not-a-real-password")
        hideKeyboard()
        shot("store-server")

        login()
        waitForTag("today-screen", 60_000)
        waitForTag("today-summary")
        check(backgroundIsDark()) { "the capture must be in the dark theme" }
        shot("store-today")

        // Last week, which the seed fills for both people: this week holds only
        // the days up to today, so early in the week it showed one ring and six
        // empty ones. Both rows must count seven logged days before the capture.
        scrollTo("week-prev")
        compose.onNodeWithTag("week-prev").performClick()
        compose.waitUntil(30_000) {
            compose.onAllNodes(hasText("of 7 on goal", substring = true)).fetchSemanticsNodes().size == 2
        }
        // The week strip right under the header, so the frame (which cuts off
        // the bottom of the screen) shows both people's rows.
        bringTo("timeline", headerBottom("view-switcher-row") + 40)
        shot("store-week")
        compose.onNodeWithTag("week-next").performClick()
        compose.waitForIdle()

        scrollTo("todos-card")
        shot("store-todos")

        // The add sheet with a meal typed in, so it reads as in use.
        compose.onNodeWithTag("add-entry").performClick()
        waitForTag("add-food-sheet")
        compose.onNodeWithTag("entry-name").performTextReplacement("Flat white")
        compose.onNodeWithTag("entry-calories").performTextReplacement("120")
        hideKeyboard()
        shot("store-add")
        compose.onNodeWithTag("sheet-close").performSemanticsAction(SemanticsActions.OnClick)
        compose.waitUntil(10_000) { compose.onAllNodes(hasTestTag("add-food-sheet")).fetchSemanticsNodes().isEmpty() }

        compose.onNodeWithTag("tab-plan").performClick()
        waitForTag("plan-status", 30_000)
        // The chart card at the top: leave room above the chart for its title.
        bringTo("plan-chart", 290)
        shot("store-plan-chart")

        // Settings, Today page card: the sections of the Today page, shown,
        // hidden and reordered. Right under the header and its chips.
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("settings-screen", 30_000)
        waitForTag("today-sections-list", 30_000)
        bringTo("today-sections-card", headerBottom("settings-chips") + 40)
        shot("store-today-sections")
    }

    private fun headerBottom(tag: String): Int =
        compose.onNodeWithTag(tag).fetchSemanticsNode().boundsInRoot.bottom.toInt()

    /**
     * Scrolls until the node tagged [tag] starts [topPx] from the top of the
     * screen: a slow drag (many steps), so there is no fling to overshoot.
     */
    private fun bringTo(tag: String, topPx: Int) {
        scrollTo(tag)
        val dy = compose.onNodeWithTag(tag).fetchSemanticsNode().boundsInRoot.top.toInt() - topPx
        if (dy > 0) {
            val x = device.displayWidth / 2
            val y0 = device.displayHeight * 4 / 5
            device.swipe(x, y0, x, (y0 - dy).coerceAtLeast(1), 80)
        }
        compose.waitForIdle()
        Thread.sleep(300)
    }

    /** Back closes the keyboard first when one is up; never press it otherwise (it would close the sheet). */
    private fun hideKeyboard() {
        compose.waitForIdle()
        if (device.executeShellCommand("dumpsys input_method").contains("mInputShown=true")) device.pressBack()
        compose.waitForIdle()
    }
}
