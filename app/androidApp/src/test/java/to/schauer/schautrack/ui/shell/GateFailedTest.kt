package to.schauer.schautrack.ui.shell

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Sweep finding: a server that cannot be reached at start left only "Try again", so a server
 * that is gone for good trapped the app. The failed gate now offers Sign out (to Login, where
 * the server is changed), as the "server too old" screen does.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class GateFailedTest {
    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    private fun tagged(root: SemanticsNode, tag: String): SemanticsNode? {
        if (root.config.getOrNull(SemanticsProperties.TestTag) == tag) return root
        return root.children.firstNotNullOfOrNull { tagged(it, tag) }
    }

    /** The click action on [n] or the first node under it that has one. */
    private fun click(n: SemanticsNode) {
        fun find(x: SemanticsNode): SemanticsNode? =
            if (x.config.getOrNull(SemanticsActions.OnClick) != null) x else x.children.firstNotNullOfOrNull(::find)
        find(n)!!.config[SemanticsActions.OnClick].action!!.invoke()
    }

    @Test
    fun `the failed gate offers Try again and Sign out`() {
        var retried = 0
        var signedOut = 0
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme { GateFailedScreen("connect timed out", signingOut = false, onRetry = { retried++ }, onSignOut = { signedOut++ }) }
        }
        repeat(10) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView)!!.semanticsOwner.unmergedRootSemanticsNode

        val signOut = tagged(root, "gate-failed-sign-out")
        assertNotNull("no Sign out on the failed gate", signOut)
        click(signOut!!)
        click(tagged(root, "error-retry")!!)
        assertEquals(1, signedOut)
        assertEquals(1, retried)
    }
}
