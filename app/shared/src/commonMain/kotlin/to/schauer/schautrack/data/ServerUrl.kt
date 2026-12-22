package to.schauer.schautrack.data

import to.schauer.schautrack.data.http.HttpUrl.Companion.toHttpUrlOrNull

/** Rules for the server URL the user types and the one the store keeps. */
object ServerUrl {
    /**
     * Normalizes what the user typed into the server field: trims
     * whitespace, defaults the scheme to https://, and drops trailing slashes.
     * Returns null for blank input (nothing to connect to) and for anything
     * OkHttp cannot parse as a URL (a space in the host, a non-numeric port):
     * every client's calls would fail with [NoServer].
     */
    fun normalizeServerUrlInput(raw: String): String? {
        var newUrl = raw.trim()
        if (newUrl.isEmpty()) return null
        val scheme = newUrl.substringBefore("://", "").lowercase()
        newUrl = if (scheme == "http" || scheme == "https") {
            // "HTTPS://host" pasted from somewhere: the scheme in lower case, not "https://HTTPS://host".
            scheme + "://" + newUrl.substringAfter("://")
        } else {
            "https://$newUrl"
        }
        newUrl = newUrl.trimEnd('/')
        return newUrl.takeIf { it.toHttpUrlOrNull() != null }
    }

    /**
     * The server URL to use given the stored preference. The old WebView build
     * stored `https://schautrack.com`; that host is now only the project website,
     * so it (and an unset value) maps to [default], the hosted production
     * instance. Any other stored URL — a self-hosted server — is kept.
     */
    fun effectiveServerUrl(stored: String?, default: String): String {
        val s = stored?.trim()?.trimEnd('/')
        if (s.isNullOrEmpty()) return default
        val host = s.toHttpUrlOrNull()?.host?.lowercase()
        if (host == "schautrack.com" || host == "www.schautrack.com") return default
        return s
    }
}
