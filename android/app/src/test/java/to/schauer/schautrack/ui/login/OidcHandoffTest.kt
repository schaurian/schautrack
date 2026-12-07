package to.schauer.schautrack.ui.login

import androidx.lifecycle.SavedStateHandle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.auth.Pkce

/** Review round 1 (handoff-lastcode): a stale redirect replayed from recents never uses up a new attempt's verifier. */
class OidcHandoffTest {
    @Test
    fun `a code already seen is ignored and the new attempt's verifier survives it`() {
        val h = OidcHandoff(SavedStateHandle())
        val first = Pkce.generate()
        h.start("https://s.example", first)
        assertEquals("code-x", h.take("code-x", first.state)!!.code)

        // A new SSO attempt; then Android relaunches with the old oidc-done?code=code-x intent.
        val second = Pkce.generate()
        h.start("https://s.example", second)
        assertNull(h.take("code-x", first.state))
        assertNull(h.take("code-x", second.state))
        assertTrue("the new attempt is still pending", h.pending)

        val ready = h.take("code-y", second.state)!!
        assertEquals(second.verifier, ready.verifier)
        assertEquals(second.state, ready.state)
    }

    /** Review finding 22: a forged redirect (any other state) never takes the verifier. */
    @Test
    fun `a redirect with another state or none is ignored and the verifier survives`() {
        val h = OidcHandoff(SavedStateHandle())
        val p = Pkce.generate()
        val started = h.start("https://s.example", p)
        assertEquals(p.state, started.state)
        assertNull(h.take("forged", null))
        assertNull(h.take("forged", ""))
        assertNull(h.take("forged", Pkce.generate().state))
        assertFalse(h.matches(Pkce.generate().state))
        assertTrue("still pending after forged redirects", h.pending)
        assertTrue(h.matches(p.state))
        assertEquals(p.verifier, h.take("real", p.state)!!.verifier)
        assertFalse("nothing pending after the exchange", h.matches(p.state))
    }
}
