package to.schauer.schautrack.data

import to.schauer.schautrack.data.http.SessionCookieJar
import to.schauer.schautrack.data.http.splitSetCookies
import to.schauer.schautrack.data.sys.MemoryKeyValueStore
import to.schauer.schautrack.data.sys.SecureStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class SessionCookieTest {
    // Sweep APP-4: Foundation folds repeated Set-Cookie headers into one; the sid behind an affinity cookie was lost.
    @Test
    fun aFoldedSetCookieHeaderYieldsEveryCookie() {
        val folded = "affinity=abc; Path=/; Expires=Thu, 21 Oct 2027 07:28:00 GMT, schautrack.sid=s%3Axyz; Path=/; HttpOnly"
        assertEquals(
            listOf("affinity=abc; Path=/; Expires=Thu, 21 Oct 2027 07:28:00 GMT", "schautrack.sid=s%3Axyz; Path=/; HttpOnly"),
            splitSetCookies(folded),
        )
        var persisted: String? = null
        val jar = SessionCookieJar("https://st.test", null) { persisted = it }
        jar.saveFromResponse(listOf(folded))
        assertEquals("schautrack.sid=s%3Axyz", persisted)
    }

    // Sweep APP-3: a rotated cookie rewrote the token too (load, then save), racing other Keychain writes.
    @Test
    fun aRotatedCookieWritesOnlyTheCookieItem() {
        val writes = mutableListOf<String>()
        val secure = object : SecureStore {
            val map = mutableMapOf<String, String>()
            override fun read(key: String) = map[key]
            override fun write(key: String, value: String?) {
                writes += key
                if (value == null) map.remove(key) else map[key] = value
            }
        }
        val store = KeyedSessionStore(MemoryKeyValueStore(), secure) { "" }
        store.save(Session("https://st.test", "stk_t", 1L, "a@example.org", "schautrack.sid=old"))
        writes.clear()

        store.persistSessionCookie("schautrack.sid=new")

        assertEquals(listOf(KeyedSessionStore.KEY_SESSION_COOKIE), writes)
        assertEquals("schautrack.sid=new", store.load()?.sessionCookie)

        store.clear()
        writes.clear()
        store.persistSessionCookie("schautrack.sid=late")
        assertEquals(emptyList(), writes)
        assertNull(store.load())
    }
}
