package to.schauer.schautrack.ui.today

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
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
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.MacroSet
import to.schauer.schautrack.data.model.Macros
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * The entry row's macro chips at 360dp: body-size text (16sp), each a 48dp-high
 * target, all inside the screen, wrapping whole onto at most two lines with
 * every value in full. Native graphics: legacy mode measures text as zero-width.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w360dp-h800dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class EntryRowMacrosFitTest {
    private fun settle() {
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `five three-digit macro chips are 16sp, 48dp high and wrap whole at 360dp`() {
        val fake = FakeApis()
        val me: Me = fakeMe().let {
            it.copy(user = it.user.copy(onboardingCompleted = true, enabled = MacroSet(true, true, true, true, true, true)))
        }
        fake.entries.entries += Entry(id = 7, date = me.server.today, calories = 1260, name = "Big pasta", macros = Macros(100, 100, 100, 100, 100))
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val vm = TodayViewModel(fake.apis, me, rollover = false)
        settle()
        activity.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalStToastState provides StToastState()) {
                    TodayScreen(
                        fake.apis, me, NavState(), MutableSharedFlow<ServerEvent>(), TourController(),
                        onMeChanged = {}, onSessionExpired = {}, viewModel = vm,
                    )
                }
            }
        }
        settle()
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val nodes = mutableListOf<SemanticsNode>()
        fun walk(n: SemanticsNode) {
            nodes += n
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        val keys = listOf("protein", "carbs", "fat", "fiber", "sugar")
        val pills = keys.map { k -> nodes.single { it.config.getOrNull(SemanticsProperties.TestTag) == "entry-macro-7-$k" } }
        val density = activity.resources.displayMetrics.density
        val tops = pills.map { it.boundsInRoot.top }.toSet()
        assertTrue("at most two lines: $tops", tops.size <= 2)
        for ((k, p) in keys.zip(pills)) {
            val b = p.boundsInRoot
            assertTrue("$k is a 48dp target: $b", b.height / density >= 47.9f && b.width / density >= 47.9f)
            assertTrue("$k inside the 360dp screen: $b", b.right / density <= 360f)
            val texts = p.children.flatMap { it.config.getOrNull(SemanticsProperties.Text).orEmpty() }.joinToString("") { it.text }
            assertEquals("$k shows its value in full", listOf("P", "C", "F", "Fi", "S")[keys.indexOf(k)] + "100", texts)
            for (t in p.children) {
                val layouts = mutableListOf<TextLayoutResult>()
                t.config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(layouts)
                for (l in layouts) {
                    assertEquals("$k text is body size", 16f, l.layoutInput.style.fontSize.value, 0.01f)
                    assertEquals("$k on one line", 1, l.lineCount)
                    assertFalse("$k is not ellipsized", l.isLineEllipsized(0))
                }
                assertTrue("$k text inside its chip: ${t.boundsInRoot} in $b", t.boundsInRoot.right <= b.right + 0.5f && t.boundsInRoot.left >= b.left - 0.5f)
            }
        }
    }
}
