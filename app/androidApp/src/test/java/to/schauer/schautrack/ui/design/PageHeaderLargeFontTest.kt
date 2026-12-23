package to.schauer.schautrack.ui.design

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Backlog 16: at a large font size the page title was cut off ("T…"), because
 * Today's date pager beside it kept its full width. The title now keeps a
 * line of its own when the two do not fit, and a title too long for a line
 * shrinks before it ellipsizes.
 */
// Native graphics: legacy mode measures text as zero-width, so nothing would ever overflow.
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PageHeaderLargeFontTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    private fun titleLayout(title: String, actionsWidth: Int?): TextLayoutResult {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                val d = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(d.density, fontScale = 2f)) {
                    Box(Modifier.width(360.dp)) {
                        PageHeader(
                            title, statusBarInset = false,
                            actions = actionsWidth?.let { w -> { Box(Modifier.width(w.dp).height(44.dp)) } },
                        )
                    }
                }
            }
        }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        var node: SemanticsNode? = null
        fun walk(n: SemanticsNode) {
            if (n.config.getOrNull(SemanticsProperties.TestTag) == "page-header-title") node = n
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        val results = mutableListOf<TextLayoutResult>()
        node!!.config[SemanticsActions.GetTextLayoutResult].action!!.invoke(results)
        return results.single()
    }

    @Test
    fun `at 200 percent font size the title is not cut off by the actions beside it`() {
        // About Today's ‹ date › pager at this font size.
        assertFalse(titleLayout("Today", actionsWidth = 220).hasVisualOverflow)
    }

    @Test
    fun `a title too long for its line shrinks instead of ellipsizing`() {
        assertFalse(titleLayout("Ernährungsplan", actionsWidth = null).hasVisualOverflow)
    }
}
