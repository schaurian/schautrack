package to.schauer.schautrack.data.sys

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import java.security.MessageDigest
import java.security.SecureRandom

actual fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

private val random = SecureRandom()

actual fun secureRandomBytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)

/**
 * Both stores over the one private `schautrack_prefs` file the app has always
 * used, with the same keys, so an existing install keeps its session.
 */
class AndroidPrefsStore(context: Context, name: String = PREFS_NAME) : KeyValueStore, SecureStore {
    private val prefs: SharedPreferences = context.applicationContext.getSharedPreferences(name, Context.MODE_PRIVATE)

    override fun getString(key: String): String? = prefs.getString(key, null)
    override fun putString(key: String, value: String?) = prefs.edit { if (value == null) remove(key) else putString(key, value) }
    override fun getLong(key: String): Long? = if (prefs.contains(key)) prefs.getLong(key, 0L) else null
    override fun putLong(key: String, value: Long?) = prefs.edit { if (value == null) remove(key) else putLong(key, value) }
    override fun getBoolean(key: String): Boolean? = if (prefs.contains(key)) prefs.getBoolean(key, false) else null
    override fun putBoolean(key: String, value: Boolean) = prefs.edit { putBoolean(key, value) }
    override fun read(key: String): String? = getString(key)
    override fun write(key: String, value: String?) = putString(key, value)

    companion object {
        const val PREFS_NAME = "schautrack_prefs"
    }
}
