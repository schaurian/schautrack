package to.schauer.schautrack.platform

import androidx.compose.runtime.staticCompositionLocalOf
import to.schauer.schautrack.data.KeyedSessionStore
import to.schauer.schautrack.data.sys.KeyValueStore
import to.schauer.schautrack.ui.sharing.DeviceInfo

/** The user dismissed the platform's passkey sheet. */
class PasskeyCancelledException : Exception("passkey cancelled")

/**
 * What the shared UI asks of the device (MainActivity provides the Android
 * one, MainViewController the iOS one). Launcher-shaped things (pickers,
 * the camera, file save/open) are `remember…` composables in this package.
 */
interface Platform {
    /** The prefs-and-secrets store the app signs in with. */
    val sessionStore: KeyedSessionStore

    /** The same plain prefs file, for small UI flags (the goal prompt's dismissal). */
    val prefs: KeyValueStore

    /** Opens [url] in the in-app browser tab (Custom Tab / SFSafariViewController). Never a WebView. */
    fun openInBrowser(url: String)

    /**
     * Opens the server's OIDC handoff [url]; the `<app id>:/oidc-done` redirect
     * comes back as an incoming link ([rememberIncomingLinks]). Android: the
     * same Custom Tab; iOS: ASWebAuthenticationSession.
     */
    fun openAuth(url: String) = openInBrowser(url)

    /** Signs a WebAuthn challenge; the assertion JSON. Throws [PasskeyCancelledException] when dismissed. */
    suspend fun passkeyGet(requestJson: String): String

    /** Registers a passkey; the registration JSON. Throws [PasskeyCancelledException] when dismissed. */
    suspend fun passkeyCreate(creationJson: String): String

    /** Copies a secret and wipes it from the clipboard after [CLIPBOARD_CLEAR_MS]. */
    fun copySecret(text: String)

    /** Applies the app language ([code] null = the device's) through [sessionStore]. */
    fun applyLanguage(code: String?)

    /** The app and device, for Report issue. */
    fun deviceInfo(): DeviceInfo
}

const val CLIPBOARD_CLEAR_MS = 60_000L

/** The minimum API level for passkeys (Android 14); [platformApiLevel] on iOS is beyond any Android level. */
const val PASSKEY_MIN_API = 34

/** Android's SDK_INT; on iOS a value that passes [PASSKEY_MIN_API] only where passkeys work. */
expect val platformApiLevel: Int

val LocalPlatform = staticCompositionLocalOf<Platform> { error("no Platform provided") }

/** An `<scheme>:<path>?<query>` link handed to the app (an OIDC redirect, an invite link). */
data class IncomingLink(val scheme: String?, val path: String?, val query: Map<String, String>) {
    fun param(name: String): String? = query[name]
}
