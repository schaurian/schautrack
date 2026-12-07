package to.schauer.schautrack.ui.account

import to.schauer.schautrack.platform.CLIPBOARD_CLEAR_MS

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Round-2 finding 19 (plan L7): a copied secret leaves the clipboard 60 s
 * later whether or not its sheet is still open, and a later copy of the user's
 * own is left alone.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SecretClipboardTest {
    private class FakeClipboard : ClipboardPort {
        var text: String? = null
        var label: String? = null
        /** The app has lost focus: the platform hides the clip. */
        var hidden = false
        override fun set(text: String, label: String) { this.text = text; this.label = label }
        override fun currentLabel(): String? = if (hidden) null else label
        override fun clear() { text = null; label = null }
    }

    private val scope = TestScope()
    private val board = FakeClipboard()
    private val secrets = SecretClipboard(board, scope)

    @Test
    fun `the secret is wiped after 60 s with no sheet or composition around`() {
        secrets.copy("stk_secret")
        assertEquals("stk_secret", board.text)
        scope.advanceTimeBy(CLIPBOARD_CLEAR_MS - 1)
        scope.runCurrent()
        assertEquals("still there just before the 60 s", "stk_secret", board.text)
        scope.advanceTimeBy(2)
        scope.runCurrent()
        assertNull("wiped after 60 s", board.text)
    }

    @Test
    fun `a clip the user copied afterwards is not wiped`() {
        secrets.copy("stk_secret")
        board.set("my shopping list", "notes")
        secrets.onClipChanged()
        scope.advanceTimeBy(CLIPBOARD_CLEAR_MS + 1)
        scope.runCurrent()
        assertEquals("my shopping list", board.text)
    }

    @Test
    fun `in the background the secret is still wiped unless a replacement was seen`() {
        secrets.copy("stk_secret")
        board.hidden = true
        scope.advanceTimeBy(CLIPBOARD_CLEAR_MS + 1)
        scope.runCurrent()
        assertNull(board.text)

        board.hidden = false // back in the foreground
        secrets.copy("JBSWY3DPEHPK3PXP")
        board.set("copied elsewhere", "other")
        secrets.onClipChanged()
        board.hidden = true
        scope.advanceTimeBy(CLIPBOARD_CLEAR_MS + 1)
        scope.runCurrent()
        assertEquals("copied elsewhere", board.text)
    }

    @Test
    fun `a second copy restarts the 60 s`() {
        secrets.copy("first")
        scope.advanceTimeBy(30_000)
        secrets.copy("second")
        scope.advanceTimeBy(45_000)
        scope.runCurrent()
        assertEquals("second", board.text)
        scope.advanceTimeBy(16_000)
        scope.runCurrent()
        assertNull(board.text)
    }
}
