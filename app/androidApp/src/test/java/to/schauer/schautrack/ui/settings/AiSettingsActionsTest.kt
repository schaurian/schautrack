package to.schauer.schautrack.ui.settings

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.ui.settings.sections.AiSettingsActions
import to.schauer.schautrack.ui.sharing.AiState
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Design review r1 #24: the destructive button says what it removes; consent can be withdrawn. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AiSettingsActionsTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    /** testTag -> text of every tagged node. */
    private fun render(s: AiState): Map<String, String> {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent { SchautrackTheme { Column { AiSettingsActions(s, onRemoveKey = {}, onWithdraw = {}) } } }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val out = mutableMapOf<String, String>()
        fun text(n: SemanticsNode): String =
            (n.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + n.children.map(::text)).filter { it.isNotEmpty() }.joinToString(" ")
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { out[it] = text(n) }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return out
    }

    @Test
    fun `with a key the button is Remove my API key and says what else it resets`() {
        val tags = render(AiState(loading = false, hasKey = true, keyLast4 = "abcd", provider = "openai"))
        assertEquals("Remove my API key", tags["ai-clear"])
        assertEquals("Removes your key and resets the provider and model to the defaults.", tags["ai-clear-hint"])
    }

    @Test
    fun `without a key it only resets, and with nothing set there is no button`() {
        assertEquals("Reset to defaults", render(AiState(loading = false, provider = "claude"))["ai-clear"])
        assertEquals(null, render(AiState(loading = false))["ai-clear"])
    }

    @Test
    fun `a consent on file names the provider and can be withdrawn`() {
        val tags = render(AiState(loading = false, photoConsentProvider = "OpenAI"))
        assertEquals("Food photos go to OpenAI when you tap Estimate. You agreed to this on first use.", tags["ai-consent-given"])
        assertEquals("Withdraw photo consent", tags["ai-consent-withdraw"])
        assertEquals(null, render(AiState(loading = false))["ai-consent-withdraw"])
    }
}
