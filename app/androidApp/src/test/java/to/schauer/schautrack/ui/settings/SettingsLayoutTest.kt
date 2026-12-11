package to.schauer.schautrack.ui.settings

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Design review r1 #13 and #23: one place for saved foods, and every section chip reachable on a phone. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SettingsLayoutTest {
    @Test
    fun `saved foods live under Goals and tracking, not AI`() {
        assertTrue(SettingsCardId.SavedFoods in SETTINGS_CARDS.getValue(SettingsGroup.Goals))
        assertFalse(SettingsCardId.SavedFoods in SETTINGS_CARDS.getValue(SettingsGroup.Ai))
        assertEquals(1, SETTINGS_CARDS.values.flatten().count { it == SettingsCardId.SavedFoods })
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `every section chip fits a phone-width screen`() {
        val width = 360
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                Box(Modifier.width(width.dp)) { SectionChips(SettingsGroup.Goals, pending = 0) {} }
            }
        }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val chips = mutableMapOf<String, SemanticsNode>()
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.takeIf { it.startsWith("settings-chip-") }?.let { chips[it] = n }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        assertEquals(SettingsGroup.entries.size, chips.size)
        val maxPx = width * activity.resources.displayMetrics.density + 0.5f
        for ((tag, n) in chips) {
            assertTrue("$tag ends at ${n.boundsInRoot.right}px, past the ${maxPx}px screen", n.boundsInRoot.right <= maxPx)
            // ...and is not squeezed to get there: wider than its 2 x 12dp padding, so its label shows
            // (a Row would clip the last chips down to nothing). "AI" is the narrowest, about 40dp.
            val minPx = 28 * activity.resources.displayMetrics.density
            assertTrue("$tag is ${n.size.width}px wide, squeezed below ${minPx}px", n.size.width >= minPx)
        }
    }
}
