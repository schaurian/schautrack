package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.unit.dp
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Sweep APP-28 and APP-29: the summary card at large text on a small display, and RTL chevrons. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w480dp-h900dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class TodayPanelLayoutTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    /** Bounds of the calorie column and the first macro row, the card laid out [width] dp wide. */
    private fun layout(width: Int): Pair<Rect, Rect> {
        val day = LocalDate.parse("2026-12-06")
        val s = TodayState(me = fakeMe(), today = day, selected = day)
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent { SchautrackTheme { Box(Modifier.width(width.dp)) { TodayPanel(s, onOpenSettings = {}) } } }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val found = mutableMapOf<String, SemanticsNode>()
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { found.putIfAbsent(it, n) }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return found.getValue("calorie-column").boundsInRoot to found.getValue("macro-row-protein").boundsInRoot
    }

    @Test
    fun `on a narrow card the ring sits above the bars, which get the full width`() {
        val (ring, macro) = layout(260)
        assertTrue("macros below the ring: $ring / $macro", macro.top >= ring.bottom)
    }

    @Test
    fun `on a phone-width card the ring and the bars stay side by side`() {
        val (ring, macro) = layout(380)
        assertTrue("macros beside the ring: $ring / $macro", macro.left >= ring.right)
    }

    @Test
    fun `direction chevrons mirror in a right-to-left layout`() {
        assertTrue(LucideIcons.ChevronLeft.autoMirror)
        assertTrue(LucideIcons.ChevronRight.autoMirror)
        assertTrue(LucideIcons.ArrowLeft.autoMirror)
    }
}
