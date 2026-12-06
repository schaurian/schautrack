package to.schauer.schautrack.e2e

import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A3's flow (plan: "login → each tab renders its stub → set dark → shot"):
 * the four tabs, Settings' groups, Back to Today, the dark theme, sign-out.
 */
@RunWith(AndroidJUnit4::class)
class ShellFlow : E2eBase() {

    private val tabs = listOf("today" to "today-screen", "plan" to "plan-screen", "settings" to "settings-screen", "account" to "account-screen")

    private fun visitTabs() {
        for ((tab, screen) in tabs) {
            compose.onNodeWithTag("tab-$tab").performClick()
            waitForTag(screen)
            compose.onNodeWithTag("tab-$tab").assertIsSelected()
            if (tab == "settings") {
                for (g in listOf("goals", "preferences", "sharing", "ai", "help")) waitForTag("settings-group-$g")
            }
            shot(tab)
        }
    }

    @Test
    fun shell() {
        launch()
        login()
        waitForTag("today-screen")

        visitTabs()

        // System Back from another tab returns to Today.
        compose.onNodeWithTag("tab-plan").performClick()
        waitForTag("plan-screen")
        device.pressBack()
        waitForTag("today-screen")
        compose.onNodeWithTag("tab-today").assertIsSelected()

        shot("shell")
        setTheme(Mode.Dark)
        waitForTag("today-screen")
        visitTabs()
        shot("shell")

        logout()
    }
}
