package to.schauer.schautrack.ui.account

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.plan.ConsentNotice
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/** Lane A: Account's plain-language values (passkeys, token scopes) and the plan's consent line. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AccountLabelsTest {
    private val allWrite = listOf("entries", "weight", "todos", "foods", "notes", "plan", "links", "settings").map { "$it:write" }

    private fun settle() = repeat(10) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    private fun tagged(root: ViewRootForTest): Map<String, String> {
        val out = mutableMapOf<String, String>()
        fun text(n: SemanticsNode): String = n.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString("") { it.text } + n.children.joinToString("") { text(it) }
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { out[it] = text(n) }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return out
    }

    private fun render(content: @Composable () -> Unit): Pair<ComponentActivity, () -> Map<String, String>> {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent { SchautrackTheme { Column { content() } } }
        settle()
        return activity to { settle(); tagged(findRoot(activity.window.decorView) ?: error("no compose root")) }
    }

    @Test
    fun `scope parts read as full access, areas or view only`() {
        assertEquals(listOf(ScopePart.Full), scopeParts(allWrite + "ai:estimate"))
        assertEquals(listOf(ScopePart.FullExceptAi), scopeParts(allWrite))
        assertEquals(
            listOf(ScopePart.Area("entries", viewOnly = false), ScopePart.Area("weight", viewOnly = true), ScopePart.Ai),
            scopeParts(listOf("weight:read", "entries:write", "ai:estimate")),
        )
    }

    @Test
    fun `token scopes and passkeys render in plain language`() {
        val (_, tags) = render {
            Text(scopeSummary(listOf("weight:read", "entries:write", "foods:write")), Modifier.testTag("scopes"))
            Text(scopeSummary(allWrite + "ai:estimate"), Modifier.testTag("full"))
            Text(passkeyRowValue(0), Modifier.testTag("pk0"))
            Text(passkeyRowValue(2), Modifier.testTag("pk2"))
        }
        val t = tags()
        assertEquals("Food entries, Weight (view only), Saved foods", t["scopes"])
        assertEquals("Full access", t["full"])
        assertEquals("None", t["pk0"])
        assertEquals("2 passkeys", t["pk2"])
    }

    @Test
    fun `the consent line keeps the GDPR citation behind Why we ask`() {
        val (activity, tags) = render { ConsentNotice() }
        val before = tags()
        assertFalse(before.toString(), before.getValue("consent-notice").contains("Art."))
        assertEquals("Why we ask", before["consent-why"])
        assertFalse(before.toString(), "consent-why-text" in before)

        val root = findRoot(activity.window.decorView)!!
        fun find(n: SemanticsNode): SemanticsNode? =
            if (n.config.getOrNull(SemanticsProperties.TestTag) == "consent-why") n else n.children.firstNotNullOfOrNull(::find)
        val why = find(root.semanticsOwner.unmergedRootSemanticsNode)!!
        why.config[androidx.compose.ui.semantics.SemanticsActions.OnClick].action!!.invoke()
        val after = tags()
        assertTrue(after.toString(), after.getValue("consent-why-text").contains("Art. 9(2)(a) GDPR"))
    }
}
