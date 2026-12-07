package to.schauer.schautrack.platform

import io.ktor.http.decodeURLQueryComponent
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import platform.UIKit.UIViewController

/** The process-wide view controller system sheets are presented from; MainViewController fills it. */
object PlatformHost {
    var rootViewController: UIViewController? = null

    /** The topmost presented controller, so a sheet over a sheet still has a host. */
    fun presenter(): UIViewController? {
        var c = rootViewController ?: return null
        while (true) c = c.presentedViewController ?: return c
    }
}

/**
 * Links handed to the app: `onOpenURL` (the OIDC redirect, an invite link)
 * and ASWebAuthenticationSession's callback. The last one is replayed to a new
 * collector, as Android re-reads the activity's intent.
 */
object IosLinks {
    private val _links = MutableSharedFlow<IncomingLink>(replay = 1, extraBufferCapacity = 8)
    val links: SharedFlow<IncomingLink> = _links.asSharedFlow()

    /** Called from Swift with the URL's absolute string. */
    fun open(url: String) {
        parseLink(url)?.let { _links.tryEmit(it) }
    }
}

/** `scheme:/path?query` or `scheme://host/path?query`, as Android's Uri reads it (path and decoded query). */
fun parseLink(url: String): IncomingLink? {
    val colon = url.indexOf(':').takeIf { it > 0 } ?: return null
    val scheme = url.substring(0, colon)
    var rest = url.substring(colon + 1).substringBefore('#')
    if (rest.startsWith("//")) {
        val afterAuthority = rest.substring(2)
        val cut = afterAuthority.indexOfFirst { it == '/' || it == '?' }
        rest = if (cut < 0) "" else afterAuthority.substring(cut)
    }
    val path = rest.substringBefore('?').ifEmpty { null }
    val query = rest.substringAfter('?', "").split('&').filter { it.isNotEmpty() }.associate { kv ->
        val k = kv.substringBefore('=').decodeURLQueryComponent(plusIsSpace = true)
        val v = kv.substringAfter('=', "").decodeURLQueryComponent(plusIsSpace = true)
        k to v
    }
    return IncomingLink(scheme, path, query)
}
