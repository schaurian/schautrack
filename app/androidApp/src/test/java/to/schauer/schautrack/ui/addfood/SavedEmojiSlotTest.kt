package to.schauer.schautrack.ui.addfood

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
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Design review r1 #12: a saved food without an emoji keeps the slot, so every name starts at the same x. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SavedEmojiSlotTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `the slot is as wide with an emoji as without one`() {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent { SchautrackTheme { Column { SavedEmojiSlot("🥣"); SavedEmojiSlot(null) } } }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val slots = mutableListOf<SemanticsNode>()
        fun walk(n: SemanticsNode) {
            if (n.config.getOrNull(SemanticsProperties.TestTag) == "saved-emoji-slot") slots += n
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        assertEquals(2, slots.size)
        val expected = (24 * activity.resources.displayMetrics.density).toInt()
        assertEquals(expected, slots[0].size.width)
        assertEquals(expected, slots[1].size.width)
    }
}
