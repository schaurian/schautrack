package to.schauer.schautrack.data.sys

import platform.Security.SecItemUpdate
import platform.Security.errSecItemNotFound
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDictionaryRef
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFRetain
import platform.CoreFoundation.CFStringRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFBooleanTrue
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.NSMutableDictionary
import platform.Foundation.NSString
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.errSecSuccess
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecMatchLimit
import platform.Security.kSecMatchLimitOne
import platform.Security.kSecReturnData
import platform.Security.kSecValueData

/** The Keychain behind three calls, so [KeychainSecureStore] is testable over a map. */
interface Keychain {
    fun read(account: String): String?
    fun write(account: String, value: String)
    fun delete(account: String)
}

/** The token and the session cookie: never in NSUserDefaults, only here. */
class KeychainSecureStore(private val keychain: Keychain = SystemKeychain) : SecureStore {
    override fun read(key: String): String? = keychain.read(key)
    override fun write(key: String, value: String?) {
        if (value == null) keychain.delete(key) else keychain.write(key, value)
    }
}

/**
 * The `kSec*` constants are `CFStringRef`s; each is bridged to `NSString`
 * explicitly (a raw CPointer handed to `setObject` would be boxed). CFRetain
 * before CFBridgingRelease keeps the immortal constants balanced.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
fun CFStringRef?.bridged(): NSString = CFBridgingRelease(CFRetain(this)) as NSString

@OptIn(ExperimentalForeignApi::class)
private inline fun <R> NSMutableDictionary.useCF(block: (CFDictionaryRef?) -> R): R {
    val retained = CFBridgingRetain(this)
    try {
        @Suppress("UNCHECKED_CAST")
        return block(retained as CFDictionaryRef?)
    } finally {
        CFBridgingRelease(retained)
    }
}

/**
 * One generic-password item per key under [SERVICE], readable after the first
 * unlock and never migrated to another device (ThisDeviceOnly). A write updates
 * the item in place (data and accessibility class) and adds it when there is none:
 * a delete-then-add left a window in which a concurrent read saw no token.
 */
@OptIn(ExperimentalForeignApi::class)
object SystemKeychain : Keychain {
    const val SERVICE = "to.schauer.schautrack.session"

    override fun read(account: String): String? = memScoped {
        val out = alloc<CFTypeRefVar>()
        val query = identity(account).apply { setObject(kSecMatchLimitOne.bridged(), kSecMatchLimit.bridged()) }
        val status = query.useCF { q ->
            // kSecReturnData must be the CF boolean itself (an NSNumber would be boxed as a CFNumber → errSecParam).
            CFDictionarySetValue(q?.reinterpret(), kSecReturnData, kCFBooleanTrue)
            SecItemCopyMatching(q, out.ptr)
        }
        if (status != errSecSuccess) return@memScoped null
        (CFBridgingRelease(out.value) as? NSData)?.decodeUtf8()
    }

    override fun write(account: String, value: String) {
        val changes = NSMutableDictionary().apply {
            setObject(value.toNSData(), kSecValueData.bridged())
            setObject(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.bridged(), kSecAttrAccessible.bridged())
        }
        val updated = identity(account).useCF { q -> changes.useCF { c -> SecItemUpdate(q, c) } }
        val status = if (updated == errSecItemNotFound) keychainAddQuery(account, value).useCF { SecItemAdd(it, null) } else updated
        if (status != errSecSuccess) println("Schautrack: Keychain write of $account failed ($status)")
    }

    override fun delete(account: String) {
        val status = identity(account).useCF { SecItemDelete(it) }
        if (status != errSecSuccess && status != errSecItemNotFound) println("Schautrack: Keychain delete of $account failed ($status)")
    }

    /** The dictionary SecItemAdd receives; the only place an item's attributes are built. */
    fun keychainAddQuery(account: String, value: String): NSMutableDictionary = identity(account).apply {
        setObject(value.toNSData(), kSecValueData.bridged())
        setObject(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.bridged(), kSecAttrAccessible.bridged())
    }

    private fun identity(account: String): NSMutableDictionary = NSMutableDictionary().apply {
        setObject(kSecClassGenericPassword.bridged(), kSecClass.bridged())
        setObject(SERVICE, kSecAttrService.bridged())
        setObject(account, kSecAttrAccount.bridged())
    }
}
