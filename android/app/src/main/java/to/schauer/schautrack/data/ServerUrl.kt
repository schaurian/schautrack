package to.schauer.schautrack.data

import android.net.Uri

/** Rules for the server URL the user types and the one the store keeps. */
object ServerUrl {
    /**
     * Normalizes what the user typed into the server field: trims
     * whitespace, defaults the scheme to https://, and drops trailing slashes.
     * Returns null for blank input (nothing to connect to).
     */
    fun normalizeServerUrlInput(raw: String): String? {
        var newUrl = raw.trim()
        if (newUrl.isEmpty()) return null
        if (!newUrl.startsWith("http://") && !newUrl.startsWith("https://")) {
            newUrl = "https://$newUrl"
        }
        return newUrl.trimEnd('/')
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
        val host = Uri.parse(s).host?.lowercase()
        if (host == "schautrack.com" || host == "www.schautrack.com") return default
        return s
    }
}
