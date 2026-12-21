package to.schauer.schautrack.e2e

import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Not a test: the colour-parity capture run. Signs in to the seeded demo
 * account (`scripts/demo-seed.ts`) and writes `{dark|light}-color-*.png` to
 * [SHOTS] for Today (summary, week strip, entries), Settings and the Plan
 * chart, then pushes today over the calorie limit and captures the summary
 * again, so the warning/danger colours are in the set. Compare them with the
 * web's `docs/screenshots`. Skipped unless `-e colorShots true` is passed.
 * With `-e colorState <name>` it captures only Today and the week strip as
 * `*-color-today-<name>.png` / `*-color-week-<name>.png`, for an account state
 * set up beforehand (an empty day, calories only, a macro without a goal).
 */
@RunWith(AndroidJUnit4::class)
class ColorShotsFlow : E2eBase() {

    private fun scrollTo(tag: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo()
        compose.waitForIdle()
    }

    private fun captureToday(suffix: String) {
        compose.onNodeWithTag("tab-today").performClick()
        waitForTag("today-summary", 30_000)
        scrollTo("today-summary")
        shot("color-today$suffix")
        scrollTo("timeline")
        shot("color-week$suffix")
    }

    private fun captureAll(suffix: String) {
        captureToday(suffix)
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("settings-screen", 30_000)
        shot("color-settings$suffix")
        compose.onNodeWithTag("tab-plan").performClick()
        waitForTag("plan-chart", 30_000)
        scrollTo("plan-chart")
        shot("color-plan$suffix")
    }

    @Test
    fun capture() {
        assumeTrue("capture run only: pass -e colorShots true", args.getString("colorShots") == "true")
        launch()
        setTheme(Mode.Dark)
        login()
        waitForTag("today-screen", 60_000)
        val state = args.getString("colorState")
        if (state != null) {
            captureToday("-$state")
            setTheme(Mode.Light)
            captureToday("-$state")
            return
        }
        captureAll("")
        setTheme(Mode.Light)
        captureAll("")

        // Over the limit: the ring and the strip's today dot turn warning/destructive.
        check(apiPost("entries", """{"calories":2500,"name":"Colour check"}""") in 200..299) { "seed entry failed" }
        setTheme(Mode.Dark)
        captureAll("-over")
        setTheme(Mode.Light)
        captureAll("-over")
    }
}
