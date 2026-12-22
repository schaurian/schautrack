package to.schauer.schautrack.data.sys

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrService
import platform.Security.kSecValueData
import to.schauer.schautrack.data.KeyedSessionStore
import to.schauer.schautrack.data.Session
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The iOS session: the token and the session cookie live only in the Keychain, never in the plain prefs. */
@OptIn(ExperimentalForeignApi::class)
class KeychainStoreTest {
    private class MapKeychain : Keychain {
        val items = mutableMapOf<String, String>()
        override fun read(account: String) = items[account]
        override fun write(account: String, value: String) { items[account] = value }
        override fun delete(account: String) { items.remove(account) }
    }

    @Test
    fun theTokenAndCookieGoToTheKeychainOnly() {
        val prefs = MemoryKeyValueStore()
        val keychain = MapKeychain()
        val store = KeyedSessionStore(prefs, KeychainSecureStore(keychain)) { "https://staging.schautrack.com" }
        store.save(Session("https://staging.schautrack.com", "st_secret_token", 42L, "ios-test@example.org", "sid=abc"))

        assertEquals("st_secret_token", keychain.items["api_token"])
        assertEquals("sid=abc", keychain.items["session_cookie"])
        assertNull(prefs.getString("api_token"))
        assertNull(prefs.getString("session_cookie"))
        assertEquals("st_secret_token", store.load()?.token)

        store.clear()
        assertTrue(keychain.items.isEmpty())
        assertNull(store.load())
    }

    /** APP-1: a reinstall keeps the Keychain but not NSUserDefaults; the orphaned token is wiped, not used. */
    @Test
    fun aReinstallWithTheOldKeychainTokenStartsAtLoginAndWipesIt() {
        val keychain = MapKeychain()
        KeyedSessionStore(MemoryKeyValueStore(), KeychainSecureStore(keychain)) { "" }
            .save(Session("https://self.example.org", "st_secret_token", 42L, "ios-test@example.org", "sid=abc"))

        val reinstalled = KeyedSessionStore(MemoryKeyValueStore(), KeychainSecureStore(keychain)) { "" }
        assertNull(reinstalled.load())
        assertTrue(keychain.items.isEmpty())
    }

    @Test
    fun keychainItemsStayOnThisDeviceAndUnderTheAppsService() {
        val q = SystemKeychain.keychainAddQuery("api_token", "v")
        assertEquals(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.bridged(), q.objectForKey(kSecAttrAccessible.bridged()))
        assertEquals(SystemKeychain.SERVICE, q.objectForKey(kSecAttrService.bridged()))
        assertEquals("to.schauer.schautrack.session", SystemKeychain.SERVICE)
        assertEquals("v", (q.objectForKey(kSecValueData.bridged()) as NSData).decodeUtf8())
    }
}
