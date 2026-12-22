package to.schauer.schautrack.data.http

import io.ktor.client.engine.darwin.Darwin
import platform.Foundation.NSHTTPCookieAcceptPolicy
import platform.Foundation.NSURLSessionConfiguration

/**
 * NSURLSession without its own cookie jar or response cache: SessionCookieJar
 * is the only place the session cookie lives (sign-out clears it), and no API
 * response is kept on disk.
 */
fun configureDarwinSession(c: NSURLSessionConfiguration) {
    c.HTTPCookieStorage = null
    c.HTTPShouldSetCookies = false
    c.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicy.NSHTTPCookieAcceptPolicyNever
    c.URLCache = null
    // The fallback only: KtorTransport sets each call's own (Timeouts; 90 s only for the AI estimate, export, import).
    c.timeoutIntervalForRequest = Timeouts.DEFAULT_READ_MS / 1000.0
}

actual fun platformTransport(): HttpTransport = KtorTransport(
    Darwin.create {
        configureSession { configureDarwinSession(this) }
    },
    Timeouts.DEFAULT_READ_MS,
)
