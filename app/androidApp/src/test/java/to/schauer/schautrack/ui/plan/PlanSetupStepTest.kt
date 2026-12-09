package to.schauer.schautrack.ui.plan

import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDecoration
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.ui.theme.darkStColors
import to.schauer.schautrack.ui.theme.lightStColors

/** Design review r1 #20: a finished setup step is a check and muted text, never struck through (that read as deleted). */
class PlanSetupStepTest {
    @Test
    fun `a finished step is muted, not struck through`() {
        val base = TextStyle(textDecoration = TextDecoration.LineThrough)
        for (c in listOf(lightStColors(), darkStColors())) {
            val done = setupStepStyle(true, base, c)
            assertEquals(c.mutedFg, done.color)
            assertEquals(TextDecoration.None, done.textDecoration)
            val open = setupStepStyle(false, base, c)
            assertEquals(c.foreground, open.color)
            assertEquals(TextDecoration.None, open.textDecoration)
        }
    }
}
