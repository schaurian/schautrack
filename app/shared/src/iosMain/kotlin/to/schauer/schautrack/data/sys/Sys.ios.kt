package to.schauer.schautrack.data.sys

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.CoreCrypto.CC_SHA256
import platform.CoreCrypto.CC_SHA256_DIGEST_LENGTH
import platform.Foundation.NSUserDefaults
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault

@OptIn(ExperimentalForeignApi::class)
actual fun sha256(data: ByteArray): ByteArray {
    val out = ByteArray(CC_SHA256_DIGEST_LENGTH)
    val input = if (data.isEmpty()) ByteArray(1) else data
    input.usePinned { inp ->
        out.usePinned { o ->
            CC_SHA256(inp.addressOf(0), data.size.convert(), o.addressOf(0).reinterpret())
        }
    }
    return out
}

@OptIn(ExperimentalForeignApi::class)
actual fun secureRandomBytes(size: Int): ByteArray {
    val out = ByteArray(size)
    if (size == 0) return out
    val rc = out.usePinned { SecRandomCopyBytes(kSecRandomDefault, size.convert(), it.addressOf(0)) }
    check(rc == errSecSuccess) { "SecRandomCopyBytes failed: $rc" }
    return out
}

/** Non-secret settings in NSUserDefaults. */
class IosDefaultsStore : KeyValueStore {
    private val d = NSUserDefaults.standardUserDefaults
    override fun getString(key: String): String? = d.stringForKey(key)
    override fun putString(key: String, value: String?) = if (value == null) d.removeObjectForKey(key) else d.setObject(value, key)
    override fun getLong(key: String): Long? = if (d.objectForKey(key) == null) null else d.integerForKey(key)
    override fun putLong(key: String, value: Long?) = if (value == null) d.removeObjectForKey(key) else d.setInteger(value, key)
    override fun getBoolean(key: String): Boolean? = if (d.objectForKey(key) == null) null else d.boolForKey(key)
    override fun putBoolean(key: String, value: Boolean) = d.setBool(value, key)
}
