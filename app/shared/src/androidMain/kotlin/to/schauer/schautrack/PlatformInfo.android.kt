package to.schauer.schautrack

import android.net.Uri
import android.os.Build
import android.security.NetworkSecurityPolicy

/** Whether the platform's network security config lets the app talk plain HTTP to [url]'s host. */
actual fun cleartextAllowed(url: String): Boolean {
    val host = Uri.parse(url).host ?: return false
    return NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host)
}

/** The name the app's token gets on the server (Account → API tokens). */
actual fun tokenName(): String = "Android app (${Build.MANUFACTURER} ${Build.MODEL})".take(60)
