package to.schauer.schautrack.ui.addfood

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.platform.testTag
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
import to.schauer.schautrack.data.model.AiUsage
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Design review r1 #22: the remaining AI estimates (photos and descriptions) are a sentence, not a bare "10" or "0 / 10". */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoEstimatesLeftTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    private fun texts(vararg usages: AiUsage): List<String> {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme { Column { usages.forEach { PhotoEstimatesLeft(it, Modifier.testTag("left")) } } }
        }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val out = mutableListOf<String>()
        fun walk(n: SemanticsNode) {
            if (n.config.getOrNull(SemanticsProperties.TestTag) == "left") {
                out += n.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString { it.text }
            }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return out
    }

    @Test
    fun `a daily limit reads as estimates left today, singular and plural`() {
        assertEquals(
            listOf("10 AI estimates left today", "1 AI estimate left today", "0 AI estimates left today"),
            texts(AiUsage(usedToday = 0, dailyLimit = 10, remaining = 10), AiUsage(9, 10, 1), AiUsage(10, 10, 0)),
        )
    }

    @Test
    fun `no limit and no key show nothing`() {
        assertEquals(emptyList<String>(), texts(AiUsage(3, null, null), AiUsage(0, 0, 0)))
    }
}
