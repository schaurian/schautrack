package to.schauer.schautrack.ui.login

import androidx.lifecycle.SavedStateHandle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.auth.Pkce

/** Review round 1 (handoff-lastcode): a stale redirect replayed from recents never uses up a new attempt's verifier. */
class OidcHandoffTest {
    @Test
    fun `a code already seen is ignored and the new attempt's verifier survives it`() {
        val h = OidcHandoff(SavedStateHandle())
        h.start("https://s.example", Pkce.generate())
        assertEquals("code-x", h.take("code-x")!!.code)

        // A new SSO attempt; then Android relaunches with the old oidc-done?code=code-x intent.
        val second = Pkce.generate()
        h.start("https://s.example", second)
        assertNull(h.take("code-x"))
        assertTrue("the new attempt is still pending", h.pending)

        val ready = h.take("code-y")!!
        assertEquals(second.verifier, ready.verifier)
    }
}
