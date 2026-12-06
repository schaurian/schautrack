package to.schauer.schautrack.ui.login

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.AuthApi
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.SchautrackApi
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore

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
    /** Set when the server is too old for the native app: offer the web version. */
    val suggestWeb: Boolean = false,
    val signedIn: Session? = null,
)

/**
 * Drives sign-in: server URL (HTTPS only where the platform forbids cleartext),
 * email + password, then captcha / 2FA / email-code steps as the server asks,
 * then mints a token and checks it against `GET /api/v1/me`.
 */
class LoginViewModel(
    private val store: SessionStore,
    private val authFactory: (baseUrl: String) -> AuthApi,
    private val apiFactory: (baseUrl: String, token: String) -> SchautrackApi,
    private val normalizeUrl: (String) -> String?,
    private val cleartextAllowed: (url: String) -> Boolean,
    private val tokenName: String,
) : ViewModel() {

    private val _state = MutableStateFlow(LoginState(server = store.serverUrl))
    val state: StateFlow<LoginState> = _state.asStateFlow()

    private var auth: AuthApi? = null
    private var authBase: String? = null

    fun onServer(v: String) = _state.update { it.copy(server = v, error = null, suggestWeb = false) }
    fun onEmail(v: String) = _state.update { it.copy(email = v, error = null) }
    fun onPassword(v: String) = _state.update { it.copy(password = v, error = null) }
    fun onCaptcha(v: String) = _state.update { it.copy(captchaAnswer = v, error = null) }
    fun onCode(v: String) = _state.update { it.copy(code = v, error = null) }

    /** Back from the 2FA / email-code step to email + password. */
    fun restart() {
        auth = null
        _state.update { it.copy(stage = LoginStage.Credentials, code = "", error = null, captchaQuestion = null, captchaAnswer = "") }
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

    private fun submitCredentials(s: LoginState) {
        val url = normalizeUrl(s.server) ?: return fail("Enter your server's address.")
        if (url.startsWith("http://") && !cleartextAllowed(url)) {
            return fail("The server must use HTTPS (https://). Plain HTTP is not allowed.")
        }
        if (s.email.isBlank() || s.password.isEmpty()) return fail("Enter your email and password.")
        if (s.captchaQuestion != null && s.captchaAnswer.isBlank()) return fail("Answer the question to continue.")
        if (authBase != url) {
            // A new server needs a fresh cookie jar; captcha state belongs to the old one.
            auth = authFactory(url)
            authBase = url
        }
        _state.update { it.copy(server = url) }
        step { it.login(s.email, s.password, s.captchaAnswer.takeIf { _ -> s.captchaQuestion != null }) }
    }

    private fun step(call: suspend (AuthApi) -> LoginStep) {
        val a = auth ?: authFactory(_state.value.server).also { auth = it; authBase = _state.value.server }
        _state.update { it.copy(busy = true, error = null, suggestWeb = false) }
        viewModelScope.launch {
            try {
                when (val r = call(a)) {
                    LoginStep.SignedIn -> finish(a)
                    is LoginStep.NeedCaptcha -> _state.update {
                        it.copy(busy = false, stage = LoginStage.Credentials, captchaQuestion = r.question, captchaAnswer = "", error = r.error)
                    }
                    is LoginStep.NeedTotp -> _state.update { it.copy(busy = false, stage = LoginStage.Totp, error = r.error, code = if (r.error != null) "" else it.code) }
                    is LoginStep.NeedEmailCode -> _state.update { it.copy(busy = false, stage = LoginStage.EmailCode, error = r.error) }
                    is LoginStep.Lockout -> {
                        auth = null
                        _state.update { it.copy(busy = false, stage = LoginStage.Credentials, code = "", error = r.message) }
                    }
                    is LoginStep.Failed -> _state.update { it.copy(busy = false, error = r.message) }
                }
            } catch (e: ApiException) {
                _state.update { it.copy(busy = false, error = e.message, suggestWeb = e.message == AuthClient.OLD_SERVER) }
            }
        }
    }

    private suspend fun finish(a: AuthApi) {
        val server = _state.value.server
        val minted = a.mintToken(tokenName)
        val me = try {
            apiFactory(server, minted.token).me()
        } catch (e: ApiException) {
            if (e.status == 404) throw ApiException(404, null, AuthClient.OLD_SERVER)
            throw e
        }
        val session = Session(
            serverUrl = server,
            token = minted.token,
            tokenId = minted.id,
            email = me.user.email,
            sessionCookie = a.sessionCookie(),
        )
        store.save(session)
        _state.update { it.copy(busy = false, password = "", code = "", signedIn = session) }
    }

    private fun fail(msg: String) = _state.update { it.copy(error = msg) }
}
