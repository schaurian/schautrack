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
    c.timeoutIntervalForRequest = 90.0 // AI estimates can take a while (Android: readTimeout 90 s)
}

actual fun platformTransport(): HttpTransport = KtorTransport(
    Darwin.create {
        configureSession { configureDarwinSession(this) }
    },
)
