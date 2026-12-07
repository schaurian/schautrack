package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.platform.IncomingLink
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * What the OIDC handoff's redirect carried back to the app (Decided question
 * 12). [state] is the attempt's own value, echoed by the server; a consumer
 * acts only on a redirect whose state is the one it sent.
 */
data class OidcRedirect(val code: String?, val error: String?, val state: String? = null)

/**
 * Carries the `<applicationId>:/oidc-done?code=…` redirect from MainActivity
 * to whoever started the handoff (L6 login, L7 step-up and SSO link). Anything
 * whose scheme is not exactly this app's id, or whose path is not
 * `/oidc-done`, is ignored: another app could fire a look-alike intent.
 */
class OidcRedirectBus(private val applicationId: String) {
    private val _redirect = MutableStateFlow<OidcRedirect?>(null)
    val redirect: StateFlow<OidcRedirect?> = _redirect.asStateFlow()

    /** Returns true when [uri] was ours and was delivered. */
    fun offer(link: IncomingLink?): Boolean =
        offer(link?.scheme, link?.path, link?.param("code"), link?.param("error"), link?.param("state"))

    fun offer(scheme: String?, path: String?, code: String?, error: String?, state: String? = null): Boolean {
        if (scheme == null || !scheme.equals(applicationId, ignoreCase = true)) return false
        if (path != PATH) return false
        if (code.isNullOrEmpty() && error.isNullOrEmpty()) return false
        _redirect.value = OidcRedirect(code?.takeIf { it.isNotEmpty() }, error?.takeIf { it.isNotEmpty() }, state?.takeIf { it.isNotEmpty() })
        return true
    }

    /** Takes the pending redirect so it is used once. */
    fun consume(): OidcRedirect? = _redirect.value.also { _redirect.value = null }

    companion object {
        const val PATH = "/oidc-done"
    }
}

/**
 * A `https://<server>/register?invite=CODE` link opened in the app (L6
 * prefills Register from it). Only the code is kept.
 */
class InviteLinkBus {
    private val _invite = MutableStateFlow<String?>(null)
    val invite: StateFlow<String?> = _invite.asStateFlow()

    fun offer(link: IncomingLink?): Boolean = offer(link?.scheme, link?.path, link?.param("invite"))

    fun offer(scheme: String?, path: String?, code: String?): Boolean {
        if (scheme != "https" || path?.trimEnd('/') != "/register" || code.isNullOrBlank()) return false
        _invite.value = code.trim()
        return true
    }

    fun consume(): String? = _invite.value.also { _invite.value = null }
}
