package to.schauer.schautrack

import io.ktor.http.Url
import platform.UIKit.UIDevice
import to.schauer.schautrack.data.now

/**
 * App Transport Security allows plain HTTP only to the local network
 * (NSAllowsLocalNetworking in Info.plist): localhost and `.local` hosts.
 */
actual fun cleartextAllowed(url: String): Boolean {
    val host = runCatching { Url(url).host }.getOrNull()?.lowercase() ?: return false
    return host == "localhost" || host == "127.0.0.1" || host == "::1" || host.endsWith(".local")
}

actual fun tokenName(): String =
    appTokenName(if (UIDevice.currentDevice.model.startsWith("iPad")) "iPad app" else "iPhone app", kotlinx.datetime.LocalDate.now())
