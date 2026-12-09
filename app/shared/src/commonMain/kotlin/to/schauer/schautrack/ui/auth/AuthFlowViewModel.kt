package to.schauer.schautrack.ui.auth

import to.schauer.schautrack.ssoOffered
import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.model.OidcProvider
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.model.Reset2faResult
import to.schauer.schautrack.data.model.Reset2faStep
import to.schauer.schautrack.data.model.ResendResult
import to.schauer.schautrack.data.model.ResetResult
import to.schauer.schautrack.ui.login.OidcHandoff
import to.schauer.schautrack.ui.login.oidcErrorText
import to.schauer.schautrack.ui.shell.AuthScreen
import to.schauer.schautrack.ui.shell.OidcRedirect

/** An error or notice: the server's own text, or the web's copy as a string resource. */
data class Msg(val text: String? = null, val res: StringResource? = null)

enum class RegisterPhase { Loading, Disabled, Credentials, Captcha }

data class RegisterState(
    val phase: RegisterPhase = RegisterPhase.Loading,
    val inviteRequired: Boolean = false,
    val legalEnabled: Boolean = false,
    val oidc: OidcProvider? = null,
    val email: String = "",
    val password: String = "",
    val confirm: String = "",
    val invite: String = "",
    val legalAccepted: Boolean = false,
    val healthConsent: Boolean = false,
    val captchaQuestion: String = "",
    val captcha: String = "",
) {
    /**
     * The web disables Continue until every field is filled and both consents
     * are ticked; the app also waits for the invite code where one is required
     * (the web's `required` attribute does that there).
     */
    val canContinue: Boolean
        get() = email.isNotBlank() && password.isNotEmpty() && confirm.isNotEmpty() && password == confirm &&
            (!legalEnabled || (legalAccepted && healthConsent)) && (!inviteRequired || invite.isNotBlank())

    /** "Sign up with …" only where SSO is set up and no invite is needed (an SSO sign-up has no code to redeem). */
    val showSso: Boolean get() = phase == RegisterPhase.Credentials && !inviteRequired && oidc != null && ssoOffered()
}

data class VerifyState(
    val code: String = "",
    /** Seconds until the next resend is allowed (the server's 429 `cooldown`); 0 = allowed. */
    val cooldown: Int = 0,
    val resending: Boolean = false,
    /** Set when the next resend needs this captcha answered. */
    val captchaQuestion: String? = null,
    val captcha: String = "",
)

enum class CaptchaLoad { Loading, Ready, Failed }

data class ForgotState(
    val email: String = "",
    val captchaQuestion: String = "",
    /** The picture of the same challenge (GET /api/auth/captcha `svg`). */
    val captchaSvg: String = "",
    val captchaLoad: CaptchaLoad = CaptchaLoad.Loading,
    val captcha: String = "",
)

data class ResetState(
    val codeVerified: Boolean = false,
    val code: String = "",
    val password: String = "",
    val confirm: String = "",
)

enum class TwoFaStep { Request, Verify }

data class LostTwoFaState(
    val step: TwoFaStep = TwoFaStep.Request,
    val email: String = "",
    val password: String = "",
    val code: String = "",
)

/** Where a finished pre-auth screen sends the user. */
sealed interface AuthExit {
    /** Back to Login with a confirmation above its form. */
    data class ToLogin(val notice: Msg?) : AuthExit
    data class SignedIn(val session: Session) : AuthExit
}

data class AuthFlowState(
    val screen: AuthScreen,
    val busy: Boolean = false,
    val error: Msg? = null,
    val notice: Msg? = null,
    val register: RegisterState = RegisterState(),
    val verify: VerifyState = VerifyState(),
    val forgot: ForgotState = ForgotState(),
    val reset: ResetState = ResetState(),
    val lost2fa: LostTwoFaState = LostTwoFaState(),
    /** The SSO start URL to open in a Custom Tab; cleared once opened. */
    val openUrl: String? = null,
    val exit: AuthExit? = null,
)

/**
 * The pre-auth screens next to Login: Register (credentials, then the
 * captcha), Verify email (with the resend cooldown), Forgot / Reset password
 * and Lost 2FA, each as on the web.
 *
 * Everything runs on ONE [auth] client: the server keeps each step's state
 * in the session (the registration's verify code, the reset code, the 2FA
 * reset request), so the cookie jar must not change between steps. [finish]
 * mints the token on that client and saves the session.
 */
class AuthFlowViewModel(
    private val auth: AuthApi,
    private val server: String,
    start: AuthScreen,
    private val timezone: String,
    invite: String? = null,
    private val handoff: OidcHandoff? = null,
    prefillEmail: String = "",
    prefillPassword: String = "",
    private val finish: suspend (AuthApi) -> Session,
) : ViewModel() {

    private val _state = MutableStateFlow(
        AuthFlowState(
            screen = start,
            register = RegisterState(invite = invite.orEmpty(), email = prefillEmail),
            forgot = ForgotState(email = prefillEmail),
            lost2fa = LostTwoFaState(email = prefillEmail, password = prefillPassword),
        ),
    )
    val state: StateFlow<AuthFlowState> = _state.asStateFlow()

    private var cooldownJob: Job? = null

    init {
        enter(start)
    }

    /** Shows [screen], loading what it needs. */
    fun go(screen: AuthScreen) {
        _state.update { it.copy(screen = screen, error = null, notice = null) }
        enter(screen)
    }

    private fun enter(screen: AuthScreen) {
        when (screen) {
            AuthScreen.Register -> if (_state.value.register.phase == RegisterPhase.Loading) loadRegistration()
            AuthScreen.ForgotPassword -> if (_state.value.forgot.captchaLoad != CaptchaLoad.Ready) loadCaptcha()
            else -> Unit
        }
    }

    fun exitHandled() = _state.update { it.copy(exit = null) }

    private fun fail(m: Msg) = _state.update { it.copy(busy = false, error = m) }

    private fun launchBusy(block: suspend () -> Unit) {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, error = null, notice = null) }
        viewModelScope.launch {
            try {
                block()
            } catch (e: ApiException) {
                fail(Msg(e.message))
            }
        }
    }

    private suspend fun signIn() {
        val session = finish(auth)
        _state.update { it.copy(busy = false, exit = AuthExit.SignedIn(session)) }
    }

    // ---- register ----

    private fun loadRegistration() {
        viewModelScope.launch {
            val info = try { auth.registrationInfo() } catch (_: ApiException) { null }
            val oidc = try { auth.authInfo().oidc } catch (_: ApiException) { null }
            _state.update {
                it.copy(
                    register = it.register.copy(
                        // As on the web, a failed load still shows the form; the server has the last word.
                        phase = if (info != null && !info.registrationEnabled) RegisterPhase.Disabled else RegisterPhase.Credentials,
                        inviteRequired = info?.inviteRequired == true,
                        legalEnabled = info?.legalEnabled == true,
                        oidc = oidc,
                    ),
                )
            }
        }
    }

    fun editRegister(f: (RegisterState) -> RegisterState) = _state.update { it.copy(register = f(it.register), error = null) }

    fun submitRegister() {
        val r = _state.value.register
        when (r.phase) {
            RegisterPhase.Credentials -> {
                if (r.password != r.confirm) return fail(Msg(res = Res.string.auth__register_passwordsdonotmatch))
                if (!r.canContinue) return fail(Msg(res = Res.string.auth__registerflow_hint))
                launchBusy {
                    handleRegister(
                        auth.register(
                            RegisterStep.Credentials(
                                email = r.email, password = r.password, timezone = timezone,
                                inviteCode = r.invite.takeIf { it.isNotBlank() },
                                legalAccepted = r.legalEnabled && r.legalAccepted,
                                healthConsent = r.legalEnabled && r.healthConsent,
                            ),
                        ),
                    )
                }
            }
            RegisterPhase.Captcha -> {
                if (r.captcha.isBlank()) return
                launchBusy { handleRegister(auth.register(RegisterStep.CaptchaAnswer(r.captcha))) }
            }
            else -> Unit
        }
    }

    private suspend fun handleRegister(res: RegisterResult) {
        when (res) {
            is RegisterResult.NeedCaptcha -> _state.update {
                it.copy(busy = false, error = res.error?.let { e -> Msg(e) }, register = it.register.copy(phase = RegisterPhase.Captcha, captchaQuestion = res.question, captcha = ""))
            }
            RegisterResult.NeedVerification -> _state.update { it.copy(busy = false, screen = AuthScreen.VerifyEmail) }
            RegisterResult.SignedIn -> signIn()
            is RegisterResult.Failed -> _state.update {
                it.copy(
                    busy = false, error = Msg(res.message),
                    // A rejected captcha answer or a missing invite goes back to the credentials.
                    register = it.register.copy(
                        phase = RegisterPhase.Credentials, captcha = "",
                        inviteRequired = it.register.inviteRequired || res.inviteRequired,
                    ),
                )
            }
        }
    }

    // ---- verify email ----

    fun editVerify(f: (VerifyState) -> VerifyState) = _state.update { it.copy(verify = f(it.verify), error = null) }

    fun submitVerify() {
        val code = _state.value.verify.code
        if (code.isBlank()) return
        launchBusy {
            when (val r = auth.verifyEmail(code)) {
                LoginStep.SignedIn -> signIn()
                is LoginStep.NeedEmailCode -> fail(Msg(r.error, if (r.error == null) Res.string.auth__verifyemail_verificationfailed else null))
                is LoginStep.Failed -> fail(Msg(r.message))
                else -> fail(Msg(res = Res.string.auth__verifyemail_verificationfailed))
            }
        }
    }

    fun resend() {
        val v = _state.value.verify
        if (v.resending || v.cooldown > 0) return
        if (v.captchaQuestion != null && v.captcha.isBlank()) return
        _state.update { it.copy(verify = it.verify.copy(resending = true), error = null, notice = null) }
        viewModelScope.launch {
            val r = try {
                auth.resendVerification(v.captcha.takeIf { v.captchaQuestion != null })
            } catch (e: ApiException) {
                ResendResult.Failed(e.message ?: "")
            }
            when (r) {
                is ResendResult.Sent -> _state.update {
                    it.copy(notice = Msg(res = Res.string.auth__verifyemail_newcodesent), verify = it.verify.copy(resending = false, captchaQuestion = null, captcha = ""))
                }
                is ResendResult.Cooldown -> {
                    _state.update { it.copy(verify = it.verify.copy(resending = false, cooldown = r.seconds)) }
                    countDown()
                }
                is ResendResult.NeedCaptcha -> _state.update {
                    it.copy(error = r.error?.let { e -> Msg(e) }, verify = it.verify.copy(resending = false, captchaQuestion = r.question, captcha = ""))
                }
                is ResendResult.Failed -> _state.update {
                    it.copy(error = Msg(r.message.ifBlank { null }, if (r.message.isBlank()) Res.string.auth__verifyemail_couldnotresend else null), verify = it.verify.copy(resending = false))
                }
            }
        }
    }

    /** Counts [VerifyState.cooldown] down by one each second; Resend comes back at 0. */
    private fun countDown() {
        cooldownJob?.cancel()
        cooldownJob = viewModelScope.launch {
            while (_state.value.verify.cooldown > 0) {
                delay(1_000)
                _state.update { it.copy(verify = it.verify.copy(cooldown = (it.verify.cooldown - 1).coerceAtLeast(0))) }
            }
        }
    }

    // ---- forgot / reset password ----

    fun loadCaptcha() {
        _state.update { it.copy(forgot = it.forgot.copy(captchaLoad = CaptchaLoad.Loading)) }
        viewModelScope.launch {
            try {
                val c = auth.captcha()
                _state.update { it.copy(forgot = it.forgot.copy(captchaQuestion = c.question, captchaSvg = c.svg, captchaLoad = CaptchaLoad.Ready, captcha = "")) }
            } catch (_: ApiException) {
                _state.update { it.copy(forgot = it.forgot.copy(captchaLoad = CaptchaLoad.Failed)) }
            }
        }
    }

    fun editForgot(f: (ForgotState) -> ForgotState) = _state.update { it.copy(forgot = f(it.forgot), error = null) }

    fun submitForgot() {
        val f = _state.value.forgot
        if (f.email.isBlank() || f.captcha.isBlank()) return
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, error = null) }
        viewModelScope.launch {
            try {
                auth.forgotPassword(f.email, f.captcha)
                _state.update { it.copy(busy = false, screen = AuthScreen.ResetPassword) }
            } catch (e: ApiException) {
                // The server issues a new captcha after a wrong answer: fetch it, as the web shows the new one.
                _state.update { it.copy(busy = false, error = Msg(e.message ?: "", if (e.message.isNullOrBlank()) Res.string.auth__forgotpassword_requestfailed else null)) }
                loadCaptcha()
            }
        }
    }

    /**
     * "Send a new code" on Reset password: back to Forgot password with the
     * address kept, a fresh captcha (the last one was spent) and an empty answer.
     */
    fun sendNewResetCode() {
        _state.update { it.copy(screen = AuthScreen.ForgotPassword, error = null, notice = null, forgot = it.forgot.copy(captcha = ""), reset = ResetState()) }
        loadCaptcha()
    }

    fun editReset(f: (ResetState) -> ResetState) = _state.update { it.copy(reset = f(it.reset), error = null) }

    fun submitReset() {
        val r = _state.value.reset
        if (!r.codeVerified) {
            if (r.code.isBlank()) return
            launchBusy {
                when (val res = auth.resetPassword(r.code, null, null)) {
                    ResetResult.CodeVerified -> _state.update { it.copy(busy = false, reset = it.reset.copy(codeVerified = true)) }
                    ResetResult.Done -> _state.update { it.copy(busy = false, reset = it.reset.copy(codeVerified = true)) }
                    is ResetResult.Failed -> fail(Msg(res.message))
                }
            }
        } else {
            if (r.password.isEmpty() || r.confirm.isEmpty()) return
            launchBusy {
                // The code was checked in this session; the second call carries only the new password.
                when (val res = auth.resetPassword("", r.password, r.confirm)) {
                    is ResetResult.Failed -> fail(Msg(res.message))
                    else -> _state.update {
                        it.copy(busy = false, reset = ResetState(), exit = AuthExit.ToLogin(Msg(res = Res.string.auth__resetpassword_passwordupdatedsuccess)))
                    }
                }
            }
        }
    }

    // ---- lost 2FA ----

    fun editLost2fa(f: (LostTwoFaState) -> LostTwoFaState) = _state.update { it.copy(lost2fa = f(it.lost2fa), error = null) }

    /** Step 1 (email + password) emails a code; step 2 (the code) removes 2FA. Never step 2 first. */
    fun submitLost2fa() {
        val l = _state.value.lost2fa
        when (l.step) {
            TwoFaStep.Request -> {
                if (l.email.isBlank() || l.password.isEmpty()) return
                launchBusy {
                    when (val r = auth.reset2fa(Reset2faStep.Request(l.email, l.password))) {
                        is Reset2faResult.Ok -> _state.update { it.copy(busy = false, lost2fa = it.lost2fa.copy(step = TwoFaStep.Verify, password = "")) }
                        is Reset2faResult.Failed -> fail(Msg(r.message))
                    }
                }
            }
            TwoFaStep.Verify -> {
                if (l.code.isBlank()) return
                launchBusy {
                    when (val r = auth.reset2fa(Reset2faStep.Verify(l.code))) {
                        is Reset2faResult.Ok -> _state.update {
                            it.copy(
                                busy = false, lost2fa = LostTwoFaState(),
                                exit = AuthExit.ToLogin(Msg(r.message, if (r.message == null) Res.string.auth__login_twofaremovedsuccess else null)),
                            )
                        }
                        is Reset2faResult.Failed -> fail(Msg(r.message))
                    }
                }
            }
        }
    }

    // ---- SSO sign-up ----

    fun ssoStart(applicationId: String) {
        val h = handoff ?: return
        val started = h.start(server)
        val url = auth.oidcStartUrl(started.challenge, started.state, OidcPurpose.Login, OidcHandoff.redirectUri(applicationId))
        _state.update { it.copy(openUrl = url.toString(), error = null) }
    }

    fun urlOpened() = _state.update { it.copy(openUrl = null) }

    /** The handoff's redirect: exchanged once on this client (see [OidcHandoff.take]). */
    fun onOidcRedirect(r: OidcRedirect) {
        val h = handoff ?: return
        val code = r.code
        if (code == null) {
            if (!h.matches(r.state)) return
            h.cancel()
            fail(Msg(res = oidcErrorText(r.error)))
            return
        }
        val ready = h.take(code, r.state) ?: return
        launchBusy {
            when (val step = auth.oidcExchange(ready.code, ready.verifier, ready.state)) {
                LoginStep.SignedIn -> signIn()
                is LoginStep.Failed -> fail(Msg(res = oidcErrorText(step.message)))
                else -> fail(Msg(res = Res.string.auth__oidc_login_generic))
            }
        }
    }
}
