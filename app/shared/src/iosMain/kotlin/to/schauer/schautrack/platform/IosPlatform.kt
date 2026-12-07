package to.schauer.schautrack.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.AuthenticationServices.ASPresentationAnchor
import platform.AuthenticationServices.ASWebAuthenticationPresentationContextProvidingProtocol
import platform.AuthenticationServices.ASWebAuthenticationSession
import platform.Foundation.NSDate
import platform.Foundation.NSURL
import platform.Foundation.NSUserDefaults
import platform.Foundation.dateWithTimeIntervalSinceNow
import platform.SafariServices.SFSafariViewController
import platform.UIKit.UIDevice
import platform.UIKit.UIPasteboard
import platform.UIKit.UIPasteboardOptionExpirationDate
import platform.UIKit.UIPasteboardOptionLocalOnly
import platform.UIKit.UIWindow
import platform.darwin.NSObject
import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.KeyedSessionStore
import to.schauer.schautrack.data.sys.IosDefaultsStore
import to.schauer.schautrack.data.sys.KeyValueStore
import to.schauer.schautrack.data.sys.KeychainSecureStore
import to.schauer.schautrack.ui.sharing.DeviceInfo

/**
 * Passkeys on iOS need the `webcredentials:` associated domain, which only a
 * build signed with a provisioned App ID carries (no Apple identifiers were
 * created for this app yet). Until then the passkey options stay hidden, as
 * they are on Android below 14.
 */
object IosPasskeys {
    const val apiLevel: Int = 0
}

/** The iOS [Platform]: Keychain-backed session, SFSafariViewController, ASWebAuthenticationSession, an expiring pasteboard. */
object IosPlatform : Platform {
    private val defaults = IosDefaultsStore()
    override val sessionStore: KeyedSessionStore by lazy { KeyedSessionStore(defaults, KeychainSecureStore()) }
    override val prefs: KeyValueStore get() = defaults

    override fun openInBrowser(url: String) {
        val nsUrl = NSURL.URLWithString(url) ?: return
        val host = PlatformHost.presenter() ?: return
        host.presentViewController(SFSafariViewController(uRL = nsUrl), animated = true, completion = null)
    }

    private var authSession: ASWebAuthenticationSession? = null
    private val anchor = AnchorProvider()

    override fun openAuth(url: String) {
        val nsUrl = NSURL.URLWithString(url) ?: return
        val session = ASWebAuthenticationSession(uRL = nsUrl, callbackURLScheme = AppConfig.applicationId) { callback, _ ->
            callback?.absoluteString?.let(IosLinks::open)
            authSession = null
        }
        session.presentationContextProvider = anchor
        session.prefersEphemeralWebBrowserSession = false
        authSession = session
        session.start()
    }

    override suspend fun passkeyGet(requestJson: String): String = error("passkeys need a signed build with an App ID (webcredentials)")

    override suspend fun passkeyCreate(creationJson: String): String = error("passkeys need a signed build with an App ID (webcredentials)")

    override fun copySecret(text: String) {
        UIPasteboard.generalPasteboard.setItems(
            listOf(mapOf<Any?, Any?>("public.utf8-plain-text" to text)),
            options = mapOf<Any?, Any?>(
                UIPasteboardOptionExpirationDate to NSDate.dateWithTimeIntervalSinceNow(CLIPBOARD_CLEAR_MS / 1000.0),
                UIPasteboardOptionLocalOnly to true,
            ),
        )
    }

    /**
     * The account's language for this app: stored, and set as the app's
     * AppleLanguages so strings and formats follow it from the next launch
     * (iOS reads the preferred language once per process).
     */
    override fun applyLanguage(code: String?) {
        val tag = code?.trim()?.takeIf { it.isNotEmpty() }
        if (sessionStore.appLanguage == tag) return
        sessionStore.appLanguage = tag
        val d = NSUserDefaults.standardUserDefaults
        if (tag == null) d.removeObjectForKey("AppleLanguages") else d.setObject(listOf(tag), "AppleLanguages")
    }

    override fun deviceInfo(): DeviceInfo {
        val device = UIDevice.currentDevice
        return DeviceInfo(AppConfig.versionName, device.systemVersion, 0, "Apple ${device.model}")
    }
}

@OptIn(ExperimentalForeignApi::class)
private class AnchorProvider : NSObject(), ASWebAuthenticationPresentationContextProvidingProtocol {
    override fun presentationAnchorForWebAuthenticationSession(session: ASWebAuthenticationSession): ASPresentationAnchor =
        PlatformHost.rootViewController?.view?.window ?: UIWindow()
}
