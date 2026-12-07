package to.schauer.schautrack.ui.login

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import to.schauer.schautrack.data.auth.Pkce

/**
 * The app's half of the OIDC handoff (plan Decided question 12, B4): the PKCE
 * verifier and the server it was started against, kept in a
 * [SavedStateHandle] so a process death while the Custom Tab is open does not
 * lose them.
 *
 * The verifier is a credential for one exchange only: [take] removes it
 * before the caller exchanges the code, so a second redirect (another code, a
 * replayed intent) finds nothing and is ignored. [take] also skips a code it
 * has already seen, because MainActivity keeps the last redirect as its
 * intent and a recreated screen reads it again.
 *
 * A redirect whose state is not this attempt's ([matches]) is forged or
 * stale: [take] ignores it WITHOUT dropping the verifier, and callers do not
 * [cancel] on its error, so it cannot spoil the real sign-in (finding 22).
 */
class OidcHandoff(private val saved: SavedStateHandle) {

    /** A started handoff: send [challenge] and [state], keep nothing else. */
    data class Started(val challenge: String, val server: String, val state: String)

    /** A redirect that may be exchanged: [verifier] has already been dropped from saved state. */
    data class Ready(val code: String, val verifier: String, val server: String, val state: String)

    /** Whether a handoff is waiting for its redirect. */
    val pending: Boolean get() = saved.get<String>(KEY_VERIFIER) != null

    /** The server the pending handoff was started against. */
    val server: String? get() = saved.get<String>(KEY_SERVER)

    /** Starts a handoff against [server]; replaces any earlier one. */
    fun start(server: String, pkce: Pkce = Pkce.generate()): Started {
        saved[KEY_VERIFIER] = pkce.verifier
        saved[KEY_SERVER] = server
        saved[KEY_STATE] = pkce.state
        return Started(pkce.challenge, server, pkce.state)
    }

    /** Whether a redirect carrying [state] answers the pending handoff. */
    fun matches(state: String?): Boolean = pending && state != null && state == saved.get<String>(KEY_STATE)

    /**
     * Takes the verifier for [code], once. Null when no handoff is pending,
     * [state] is not the pending handoff's, or [code] was handled before; the
     * caller then ignores the redirect.
     */
    fun take(code: String, state: String?): Ready? {
        if (!matches(state)) return null
        if (code == saved.get<String>(KEY_LAST_CODE)) return null
        val verifier = saved.get<String>(KEY_VERIFIER) ?: return null
        val server = saved.get<String>(KEY_SERVER) ?: return null
        val sent = saved.get<String>(KEY_STATE) ?: return null
        saved[KEY_LAST_CODE] = code
        saved.remove<String>(KEY_VERIFIER)
        return Ready(code, verifier, server, sent)
    }

    /** Drops the pending handoff (an error redirect, or the user gave up). */
    fun cancel() {
        saved.remove<String>(KEY_VERIFIER)
    }

    companion object {
        const val KEY_VERIFIER = "oidc.verifier"
        const val KEY_SERVER = "oidc.server"
        const val KEY_LAST_CODE = "oidc.lastCode"
        const val KEY_STATE = "oidc.state"

        /** The redirect URI B4 accepts for this app: a private-use scheme (RFC 8252 §7.1). */
        fun redirectUri(applicationId: String) = "$applicationId:/oidc-done"
    }
}

/** Holds an [OidcHandoff] in a ViewModel's saved state, for screens whose own ViewModel has none. */
class OidcHandoffHolder(saved: SavedStateHandle) : ViewModel() {
    val handoff = OidcHandoff(saved)
}
