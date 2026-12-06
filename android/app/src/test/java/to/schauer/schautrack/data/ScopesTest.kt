package to.schauer.schautrack.data

import org.junit.Assert.assertEquals
import org.junit.Test

class ScopesTest {
    @Test
    fun `a pre-parity server gets the read scope where it lacks the write one`() {
        val offered = setOf("entries:read", "entries:write", "weight:write", "settings:write", "links:read", "todos:read", "ai:estimate")
        assertEquals(
            listOf("entries:write", "weight:write", "todos:read", "links:read", "settings:write", "ai:estimate"),
            scopesToRequest(offered),
        )
    }

    @Test
    fun `a parity server gets every app scope, an unknown catalogue asks for all`() {
        assertEquals(APP_SCOPES, scopesToRequest(APP_SCOPES.toSet() + "links:read"))
        assertEquals(APP_SCOPES, scopesToRequest(null))
    }
}
