package to.schauer.schautrack.ui.login

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.ui.shell.OidcRedirect
import to.schauer.schautrack.tokenName

enum class LoginStage { Credentials, Totp, EmailCode }

data class LoginState(
    val server: String = "",
    val email: String = "",
    val password: String = "",
    val captchaQuestion: String? = null,
    val captchaAnswer: String = "",
    val code: String = "",
    val stage: LoginStage = LoginStage.Credentials,
    val busy: Boolean = false,
    val error: String? = null,
    /** An error in the web's wording (a string resource); shown instead of [error]. */
    val errorRes: StringResource? = null,
    /** A confirmation above the form (password updated, 2FA removed). */
    val notice: String? = null,
    val noticeRes: StringResource? = null,
    /** Set when the server is too old for the native app: offer the web version. */
    val suggestWeb: Boolean = false,
    /** What the server at [authInfoFor] offers besides passwords (passkeys, SSO). */
    val authInfo: AuthInfo? = null,
    val authInfoFor: String? = null,
    /** A passkey assertion to request from Credential Manager (the `publicKey` options JSON). */
    val passkeyRequest: String? = null,
    val passkeyBusy: Boolean = false,
    /** The SSO start URL to open in a Custom Tab; cleared once opened. */
    val openUrl: String? = null,
    /** An SSO handoff is out in the browser. */
    val ssoWaiting: Boolean = false,
    val signedIn: Session? = null,
    /** Re-auth: the server and email are the session's, not editable (the old token is revoked on them). */
    val identityLocked: Boolean = false,
)

/**
 * Drives sign-in: server URL (HTTPS only where the platform forbids cleartext),
 * then email + password with the captcha / 2FA / email-code steps the server
 * asks for, or a passkey (Credential Manager), or SSO (the B4 handoff with
 * PKCE in a Custom Tab). Every method ends on the same client: mint a token,
 * check it against `GET /api/v1/me`, save the session.
 *
 * One client ([AuthApi], one cookie jar) per server: the captcha, 2FA, email
 * code, passkey challenge and the pre-auth screens Login opens all live in it.
 */
class LoginViewModel(
    private val store: SessionStore,
    private val authFactory: (baseUrl: String) -> AuthApi,
    apiFactory: (baseUrl: String, token: String) -> to.schauer.schautrack.data.api.MeApi,
    private val normalizeUrl: (String) -> String?,
    private val cleartextAllowed: (url: String) -> Boolean,
    tokenName: String,
) : ViewModel() {

    private val finisher = SignInFinisher(store, apiFactory, tokenName)

    private val _state = MutableStateFlow(LoginState(server = store.serverUrl))
    val state: StateFlow<LoginState> = _state.asStateFlow()

    private var auth: AuthApi? = null
    private var authBase: String? = null
    private var handoff: OidcHandoff? = null

    fun onServer(v: String) {
        if (!_state.value.identityLocked) _state.update { it.copy(server = v, error = null, errorRes = null, suggestWeb = false) }
    }
    fun onEmail(v: String) {
        if (!_state.value.identityLocked) _state.update { it.copy(email = v, error = null, errorRes = null) }
    }

    /**
     * Re-auth (Decided questions 9 and 10): sign in again as [email] on the
     * stored server only, so the token revoked first is this account's own.
     */
    fun lockIdentity(email: String) = _state.update { it.copy(email = email, identityLocked = true) }
    fun onPassword(v: String) = _state.update { it.copy(password = v, error = null, errorRes = null) }
    fun onCaptcha(v: String) = _state.update { it.copy(captchaAnswer = v, error = null, errorRes = null) }
    fun onCode(v: String) = _state.update { it.copy(code = v, error = null, errorRes = null) }

    /** The saved-state store for the SSO verifier (LoginScreen owns the SavedStateHandle). */
    fun attachHandoff(h: OidcHandoff) {
        handoff = h
    }

    /** Back from the 2FA / email-code step to email + password. */
    fun restart() {
        auth = null
        _state.update { it.copy(stage = LoginStage.Credentials, code = "", error = null, errorRes = null, captchaQuestion = null, captchaAnswer = "") }
    }

    /** A confirmation from a pre-auth screen (reset password, lost 2FA), shown above the form. */
    fun showNotice(text: String?, res: StringResource?) {
        _state.update { it.copy(notice = text, noticeRes = if (text == null) res else null, error = null, errorRes = null, stage = LoginStage.Credentials, code = "") }
    }

    /** A pre-auth screen signed in on [client] (verify email after register); it already saved the session. */
    fun signedInElsewhere(session: Session) = _state.update { it.copy(busy = false, signedIn = session) }

    /**
     * The client the pre-auth screens Login opens should use (same cookie jar,
     * same re-auth wrapper), or null with an error when the server is unusable.
     */
    fun clientForFlow(): Pair<AuthApi, String>? {
        val url = validServer() ?: return null
        return clientFor(url) to url
    }

    /** Mints on [client] (the one [clientForFlow] gave out) and saves the session. */
    suspend fun finishOn(client: AuthApi, server: String): Session = finisher.finish(client, server)

    /** Loads what the server offers besides passwords; quietly nothing when it cannot be reached. */
    fun loadAuthInfo() {
        val url = normalizeUrl(_state.value.server) ?: return
        if (url.startsWith("http://") && !cleartextAllowed(url)) return
        if (_state.value.authInfoFor == url) return
        val a = clientFor(url)
        viewModelScope.launch {
            val info = try { a.authInfo() } catch (_: ApiException) { null }
            _state.update { it.copy(authInfo = info, authInfoFor = url) }
        }
    }

    fun submit() {
        val s = _state.value
        if (s.busy) return
        when (s.stage) {
            LoginStage.Credentials -> submitCredentials(s)
            LoginStage.Totp -> run { s.code.isNotBlank() || return fail("Enter the code from your authenticator app."); step { it.submitTotp(s.code) } }
            LoginStage.EmailCode -> run { s.code.isNotBlank() || return fail("Enter the code from the email."); step { it.verifyEmail(s.code) } }
        }
    }

    private fun validServer(): String? {
        val url = normalizeUrl(_state.value.server)
        if (url == null) {
            fail("Enter your server's address.")
            return null
        }
        if (url.startsWith("http://") && !cleartextAllowed(url)) {
            fail("The server must use HTTPS (https://). Plain HTTP is not allowed.")
            return null
        }
        _state.update { it.copy(server = url) }
        // Remember the address as soon as it is usable, not only after a
        // successful sign-in: a wrong password or a 2FA detour must not make
        // the user type their server again (release builds have no default).
        if (!_state.value.identityLocked) store.serverUrl = url
        return url
    }

    /** The client for [url]; a new server gets a fresh cookie jar (captcha state belongs to the old one). */
    private fun clientFor(url: String): AuthApi {
        auth?.let { if (authBase == url) return it }
        return authFactory(url).also { auth = it; authBase = url }
    }

    private fun submitCredentials(s: LoginState) {
        val url = validServer() ?: return
        if (s.email.isBlank() || s.password.isEmpty()) return fail("Enter your email and password.")
        if (s.captchaQuestion != null && s.captchaAnswer.isBlank()) return fail("Answer the question to continue.")
        clientFor(url)
        step { it.login(s.email, s.password, s.captchaAnswer.takeIf { _ -> s.captchaQuestion != null }) }
    }

    // ---- passkey ----

    /** Asks the server for a passkey challenge; the screen hands it to Credential Manager. */
    fun passkeyStart() {
        val s = _state.value
        if (s.busy || s.passkeyBusy) return
        val url = validServer() ?: return
        val a = clientFor(url)
        _state.update { it.copy(passkeyBusy = true, error = null, errorRes = null, notice = null, noticeRes = null) }
        viewModelScope.launch {
            try {
                // Re-auth (finding 23): only the locked account's passkey may sign in.
                val json = a.passkeyLoginBegin(expectEmail = s.email.takeIf { s.identityLocked })
                _state.update { it.copy(passkeyRequest = json) }
            } catch (e: ApiException) {
                _state.update { it.copy(passkeyBusy = false, error = e.message) }
            }
        }
    }

    /** Credential Manager returned an assertion ([responseJson]): finish on the same client. */
    fun passkeyResult(responseJson: String) {
        val a = auth ?: return passkeyFailed(null, cancelled = false)
        _state.update { it.copy(passkeyRequest = null) }
        run(a, passkey = true) { it.passkeyLoginFinish(responseJson) }
    }

    /** Credential Manager failed; a cancel by the user is not an error. */
    fun passkeyFailed(message: String?, cancelled: Boolean) {
        _state.update {
            it.copy(
                passkeyRequest = null, passkeyBusy = false,
                error = if (cancelled) null else message,
                errorRes = if (cancelled || message != null) null else Res.string.auth__login_passkeyloginfailed,
            )
        }
    }

    // ---- SSO ----

    /** Starts the OIDC handoff: a fresh PKCE pair, then the start URL for a Custom Tab. */
    fun ssoStart(applicationId: String) {
        val h = handoff ?: return
        if (_state.value.busy) return
        val url = validServer() ?: return
        val a = clientFor(url)
        val started = h.start(url)
        val s = _state.value
        val start = a.oidcStartUrl(
            started.challenge, started.state, OidcPurpose.Login, OidcHandoff.redirectUri(applicationId),
            // Re-auth (finding 23): the server mints a code only for the locked account.
            expectEmail = s.email.takeIf { s.identityLocked },
        )
        _state.update { it.copy(openUrl = start.toString(), ssoWaiting = true, error = null, errorRes = null, notice = null, noticeRes = null) }
    }

    fun urlOpened() = _state.update { it.copy(openUrl = null) }

    /** Back in the app without a redirect (the user closed the tab): stop waiting; nothing to report. */
    fun ssoReturned() {
        if (_state.value.ssoWaiting && !_state.value.busy) _state.update { it.copy(ssoWaiting = false) }
    }

    /**
     * The handoff's redirect. An error maps to the web's copy. A code is
     * exchanged only when a handoff is pending and the redirect carries its
     * state, once: the verifier is dropped from saved state before the
     * exchange, so another redirect finds none. A redirect with another state
     * (forged, finding 22) changes nothing.
     */
    fun onOidcRedirect(r: OidcRedirect) {
        val h = handoff ?: return
        val code = r.code
        if (code == null) {
            if (!h.matches(r.state)) return
            h.cancel()
            _state.update { it.copy(ssoWaiting = false, busy = false, error = null, errorRes = oidcErrorText(r.error)) }
            return
        }
        val ready = h.take(code, r.state) ?: return
        _state.update { it.copy(server = ready.server, ssoWaiting = false) }
        run(clientFor(ready.server), sso = true) { it.oidcExchange(ready.code, ready.verifier, ready.state) }
    }

    // ---- shared ----

    private fun step(call: suspend (AuthApi) -> LoginStep) {
        val a = auth ?: clientFor(_state.value.server)
        run(a, passkey = false, call = call)
    }

    private fun run(a: AuthApi, passkey: Boolean = false, sso: Boolean = false, call: suspend (AuthApi) -> LoginStep) {
        _state.update { it.copy(busy = true, error = null, errorRes = null, suggestWeb = false, notice = null, noticeRes = null) }
        viewModelScope.launch {
            try {
                when (val r = call(a)) {
                    LoginStep.SignedIn -> {
                        val session = finishOn(a, _state.value.server)
                        _state.update { it.copy(busy = false, passkeyBusy = false, password = "", code = "", signedIn = session) }
                    }
                    is LoginStep.NeedCaptcha -> _state.update {
                        it.copy(busy = false, passkeyBusy = false, stage = LoginStage.Credentials, captchaQuestion = r.question, captchaAnswer = "", error = r.error)
                    }
                    is LoginStep.NeedTotp -> _state.update {
                        it.copy(busy = false, passkeyBusy = false, stage = LoginStage.Totp, error = r.error, code = if (r.error != null) "" else it.code)
                    }
                    is LoginStep.NeedEmailCode -> _state.update { it.copy(busy = false, passkeyBusy = false, stage = LoginStage.EmailCode, error = r.error) }
                    is LoginStep.Lockout -> {
                        auth = null
                        _state.update { it.copy(busy = false, passkeyBusy = false, stage = LoginStage.Credentials, code = "", error = r.message) }
                    }
                    is LoginStep.Failed -> _state.update {
                        when {
                            sso -> it.copy(busy = false, error = null, errorRes = oidcErrorText(r.message))
                            passkey && r.message == PASSKEY_ACCOUNT_MISMATCH ->
                                it.copy(busy = false, passkeyBusy = false, error = null, errorRes = Res.string.reauth_other_account)
                            passkey -> it.copy(busy = false, passkeyBusy = false, error = r.message)
                            else -> it.copy(busy = false, error = r.message)
                        }
                    }
                }
            } catch (e: ApiException) {
                _state.update { it.copy(busy = false, passkeyBusy = false, error = e.message, suggestWeb = e.message == AuthClient.OLD_SERVER) }
            }
        }
    }

    private fun fail(msg: String) = _state.update { it.copy(error = msg, errorRes = null) }
}

/** The server's answer when a re-auth's passkey belongs to another account (finding 23). */
const val PASSKEY_ACCOUNT_MISMATCH = "passkey_account_mismatch"
