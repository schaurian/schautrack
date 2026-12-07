package to.schauer.schautrack.data.sys

/** SHA-256 (MessageDigest on Android, CommonCrypto on iOS). */
expect fun sha256(data: ByteArray): ByteArray

/** Cryptographically secure random bytes (SecureRandom / SecRandomCopyBytes); throws when the platform cannot supply them. */
expect fun secureRandomBytes(size: Int): ByteArray

/** Plain preferences: server URL, theme, language and other non-secret device settings. */
interface KeyValueStore {
    fun getString(key: String): String?
    fun putString(key: String, value: String?) // null removes
    fun getLong(key: String): Long?
    fun putLong(key: String, value: Long?) // null removes
    fun getBoolean(key: String): Boolean?
    fun putBoolean(key: String, value: Boolean)
}

/** Secrets: the API token and the session cookie. */
interface SecureStore {
    fun read(key: String): String?
    fun write(key: String, value: String?) // null deletes
}

/** In-memory stores, for tests and previews. */
class MemoryKeyValueStore : KeyValueStore, SecureStore {
    private val map = mutableMapOf<String, Any>()
    override fun getString(key: String): String? = map[key] as? String
    override fun putString(key: String, value: String?) { if (value == null) map.remove(key) else map[key] = value }
    override fun getLong(key: String): Long? = map[key] as? Long
    override fun putLong(key: String, value: Long?) { if (value == null) map.remove(key) else map[key] = value }
    override fun getBoolean(key: String): Boolean? = map[key] as? Boolean
    override fun putBoolean(key: String, value: Boolean) { map[key] = value }
    override fun read(key: String): String? = getString(key)
    override fun write(key: String, value: String?) = putString(key, value)
}
