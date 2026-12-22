package to.schauer.schautrack.data

import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import to.schauer.schautrack.data.api.createApis
import to.schauer.schautrack.data.http.KtorTransport
import to.schauer.schautrack.data.http.Timeouts
import to.schauer.schautrack.data.sys.MemoryKeyValueStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * APP-1: iOS keeps Keychain items across an uninstall, NSUserDefaults not. A reinstalled
 * release app found the old token with no server (release has no default), built
 * "/api/v1/" from the empty base and crashed on every launch.
 */
class OrphanedTokenTest {
    private class Stores {
        val prefs = MemoryKeyValueStore()
        val secure = MemoryKeyValueStore()
    }

    private fun orphan(): Stores = Stores().apply {
        // What a reinstall leaves: the secure items, and nothing in the plain settings.
        secure.write(KeyedSessionStore.KEY_TOKEN, "stk_old")
        secure.write(KeyedSessionStore.KEY_SESSION_COOKIE, "schautrack.sid=old")
    }

    @Test
    fun aTokenWithoutItsServerIsWipedAndTheAppStartsSignedOut() {
        val s = orphan()
        val store = KeyedSessionStore(s.prefs, s.secure) { "" } // the iOS release default

        assertNull(store.load())
        assertNull(s.secure.read(KeyedSessionStore.KEY_TOKEN))
        assertNull(s.secure.read(KeyedSessionStore.KEY_SESSION_COOKIE))
        assertNull(store.load())
    }

    @Test
    fun aDebugDefaultServerNeverAdoptsAnOrphanedToken() {
        val s = orphan()
        val store = KeyedSessionStore(s.prefs, s.secure) { "https://staging.schautrack.com" }

        assertNull(store.load())
        assertNull(s.secure.read(KeyedSessionStore.KEY_TOKEN))
    }

    @Test
    fun aStoredServerThatIsNoUrlIsWipedToo() {
        val s = orphan()
        s.prefs.putString(KeyedSessionStore.KEY_SERVER_URL, "https://bad host")
        val store = KeyedSessionStore(s.prefs, s.secure) { "" }

        assertNull(store.load())
        assertNull(s.secure.read(KeyedSessionStore.KEY_TOKEN))
    }

    @Test
    fun aStoredServerKeepsItsSession() {
        val s = Stores()
        val store = KeyedSessionStore(s.prefs, s.secure) { "" }
        store.save(Session("https://self.example.org", "stk_t", 7L, "a@example.org", "schautrack.sid=x"))

        assertEquals(Session("https://self.example.org", "stk_t", 7L, "a@example.org", "schautrack.sid=x"), store.load())
    }

    @Test
    fun clientsOnAnEmptyServerFailTheirCallsInsteadOfCrashingWhenBuilt() = runTest {
        var sent = 0
        val transport = KtorTransport(MockEngine { sent++; respond("{}", HttpStatusCode.OK) }, Timeouts.DEFAULT_READ_MS)
        val apis = createApis(Session("", "stk_t", 1L, "", null), transport)

        assertEquals(NoServer.MESSAGE, assertFailsWith<ApiException> { apis.me.me() }.message)
        assertEquals(NoServer.MESSAGE, assertFailsWith<ApiException> { apis.account.settings() }.message)
        assertEquals(NoServer.MESSAGE, assertFailsWith<ApiException> { AuthClient("", transport).login("a@example.org", "pw", null) }.message)
        assertEquals(0, sent)
    }

    @Test
    fun clientsOnARealServerStillCallTheSamePaths() = runTest {
        val paths = mutableListOf<String>()
        val transport = KtorTransport(MockEngine { paths += it.url.encodedPath; respond("{}", HttpStatusCode.OK) }, Timeouts.DEFAULT_READ_MS)
        val apis = createApis(Session("https://st.test/sub/", "stk_t", 1L, "", null), transport)

        runCatching { apis.me.me() }
        runCatching { apis.account.settings() }
        runCatching { AuthClient("https://st.test/sub", transport).login("a@example.org", "pw", null) }

        assertEquals("/sub/api/v1/me", paths[0])
        assertEquals("/sub/api/settings", paths[1])
        assertEquals("/api/csrf", paths.last())
    }
}
