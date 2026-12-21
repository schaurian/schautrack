package to.schauer.schautrack.ui.design

import androidx.activity.ComponentActivity
import androidx.compose.material3.LocalContentColor
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.theme.darkStColors

/**
 * A loading StButton keeps its colours. Its spinner is an infinite animation, so this
 * runs on the compose test clock with auto-advance off: StButtonTest's unbounded
 * looper idle() spun on that animation until the test JVM ran out of heap, and the
 * OutOfMemoryError killed the Compose UI dispatcher for every later Robolectric test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class StButtonLoadingTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun `a loading button keeps its colours`() {
        var seen: Color? = null
        rule.mainClock.autoAdvance = false
        rule.setContent {
            SchautrackTheme(pref = ThemePref.Dark) {
                StButton(onClick = {}, variant = StButtonVariant.Default, loading = true) { seen = LocalContentColor.current }
            }
        }
        rule.mainClock.advanceTimeByFrame()
        rule.waitForIdle()
        assertEquals(darkStColors().primaryFg, seen)
    }
}
