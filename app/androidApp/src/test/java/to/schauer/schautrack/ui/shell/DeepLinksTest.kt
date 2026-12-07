package to.schauer.schautrack.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeepLinksTest {
    private val app = "to.schauer.schautrack.staging.debug"

    @Test
    fun `the redirect bus ignores a scheme that is not the application id`() {
        val bus = OidcRedirectBus(app)
        assertFalse(bus.offer("to.schauer.schautrack", "/oidc-done", "code1", null))
        assertFalse(bus.offer("https", "/oidc-done", "code1", null))
        assertFalse(bus.offer(null, "/oidc-done", "code1", null))
        assertNull(bus.redirect.value)
    }

    @Test
    fun `the redirect bus ignores another path and an empty redirect`() {
        val bus = OidcRedirectBus(app)
        assertFalse(bus.offer(app, "/other", "code1", null))
        assertFalse(bus.offer(app, "/oidc-done", null, null))
        assertNull(bus.redirect.value)
    }

    @Test
    fun `a redirect to this app is delivered once`() {
        val bus = OidcRedirectBus(app)
        assertTrue(bus.offer(app, "/oidc-done", "code1", null, "st-1"))
        assertEquals(OidcRedirect("code1", null, "st-1"), bus.consume())
        assertNull(bus.consume())
        assertTrue(bus.offer(app, "/oidc-done", null, "access_denied"))
        assertEquals(OidcRedirect(null, "access_denied"), bus.consume())
    }

    @Test
    fun `invite links need https, the register path and a code`() {
        val bus = InviteLinkBus()
        assertFalse(bus.offer("http", "/register", "abc"))
        assertFalse(bus.offer("https", "/login", "abc"))
        assertFalse(bus.offer("https", "/register", " "))
        assertTrue(bus.offer("https", "/register", "abc"))
        assertEquals("abc", bus.consume())
    }
}
