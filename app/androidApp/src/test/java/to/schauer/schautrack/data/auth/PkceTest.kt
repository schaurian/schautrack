package to.schauer.schautrack.data.auth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PkceTest {

    // Test 9 (M-A2-4): RFC 7636 appendix B's vector. A "plain" challenge
    // (challenge == verifier) or a padded/standard base64 fails it.
    @Test
    fun `S256 challenge matches RFC 7636 appendix B`() {
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.challengeOf(verifier))
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.of(verifier).challenge)
    }

    @Test
    fun `generated verifiers are 43 to 128 unreserved chars and differ each time`() {
        val a = Pkce.generate()
        val b = Pkce.generate()
        assertTrue(a.verifier, Regex("^[A-Za-z0-9._~-]{43,128}$").matches(a.verifier))
        assertEquals(43, a.verifier.length)
        assertNotEquals(a.verifier, b.verifier)
        assertEquals(Pkce.challengeOf(a.verifier), a.challenge)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `a restored verifier outside the unreserved set is rejected`() {
        Pkce.of("too short")
    }
}
