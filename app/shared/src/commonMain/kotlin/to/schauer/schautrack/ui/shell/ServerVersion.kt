package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.data.MIN_SERVER_VERSION

/** The outcome of comparing the server's version with the oldest one the app supports. */
sealed interface VersionCheck {
    data object Ok : VersionCheck
    data class ServerTooOld(val found: String, val needed: String) : VersionCheck
}

private val SEMVER = Regex("""^v?(\d+)\.(\d+)\.(\d+)""")

/** `major.minor.patch` of [v] (a leading `v` and any suffix such as `-rc1` ignored), or null. */
fun parseVersion(v: String): List<Int>? =
    SEMVER.find(v.trim())?.groupValues?.drop(1)?.map { it.toIntOrNull() ?: return null }

/**
 * Decided question 20: a server below [min] lacks the parity API and gets the
 * "server too old" screen. Only the numeric core counts, so `3.1.0-rc1` passes
 * a `3.0.0` minimum. A version that does not parse (a dev build, an empty
 * string) passes and is logged: a self-built server must not be locked out.
 */
fun checkServerVersion(
    found: String,
    min: String = MIN_SERVER_VERSION,
    log: (String) -> Unit = { to.schauer.schautrack.platform.logWarning("Schautrack", it) },
): VersionCheck {
    val f = parseVersion(found)
    val m = parseVersion(min)
    if (f == null || m == null) {
        log("Server version '$found' (minimum '$min') does not parse; letting it through.")
        return VersionCheck.Ok
    }
    for (i in 0..2) {
        if (f[i] != m[i]) return if (f[i] > m[i]) VersionCheck.Ok else VersionCheck.ServerTooOld(found, min)
    }
    return VersionCheck.Ok
}
