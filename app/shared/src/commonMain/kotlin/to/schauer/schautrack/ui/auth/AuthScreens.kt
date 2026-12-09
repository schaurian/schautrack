package to.schauer.schautrack.ui.auth

import to.schauer.schautrack.resources.*
import androidx.compose.ui.backhandler.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.createSavedStateHandle
import to.schauer.schautrack.data.api.MeClient
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.Http
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.api.createAuthApi
import to.schauer.schautrack.tokenName
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCheckbox
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.login.OidcHandoff
import to.schauer.schautrack.ui.login.SignInFinisher
import to.schauer.schautrack.ui.shell.AuthScreen
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.AppConfig

/** The device's IANA time zone, which Register sends (the web sends the browser's). */
fun deviceTimezone(): String = kotlinx.datetime.TimeZone.currentSystemDefault().id

/**
 * The pre-auth screens next to Login: Register (prefilled from an
 * `/register?invite=` link, [invite]), verify email, forgot / reset password,
 * lost 2FA. Here they run on their own client for [serverUrl] (the invite-link
 * path); Login opens them on ITS client through [AuthFlowContent], so the
 * session steps and a re-auth's revoke-before-mint stay on one cookie jar.
 * [onSignedIn] hands over the saved [Session]; [onBack] returns to Login.
 */
@Composable
fun AuthScreens(
    screen: AuthScreen,
    serverUrl: String,
    invite: String?,
    oidc: OidcRedirectBus,
    onNavigate: (AuthScreen?) -> Unit,
    onBack: () -> Unit,
    onSignedIn: (Session) -> Unit,
    modifier: Modifier = Modifier,
) {
    val platform = LocalPlatform.current
    val vm: AuthFlowViewModel = viewModel(key = "auth-flow-$serverUrl") {
        val auth = createAuthApi(serverUrl, Http.client)
        val finisher = SignInFinisher(platform.sessionStore, { base, token -> MeClient(V1Http(base, token, Http.client)) }, tokenName())
        AuthFlowViewModel(
            auth = auth, server = serverUrl, start = screen, timezone = deviceTimezone(), invite = invite,
            handoff = OidcHandoff(createSavedStateHandle()),
            finish = { a -> finisher.finish(a, serverUrl) },
        )
    }
    val redirect by oidc.redirect.collectAsStateWithLifecycle()
    LaunchedEffect(redirect) { if (redirect != null) oidc.consume()?.let(vm::onOidcRedirect) }
    AuthFlowContent(
        vm, modifier,
        onToLogin = { onBack() },
        onSignedIn = onSignedIn,
        onScreen = { onNavigate(it) },
    )
}

/**
 * Renders [vm]'s current screen. [onToLogin] leaves for Login (with a notice
 * from a finished reset), [onSignedIn] after a sign-in.
 */
@Composable
fun AuthFlowContent(
    vm: AuthFlowViewModel,
    modifier: Modifier = Modifier,
    onToLogin: (Msg?) -> Unit,
    onSignedIn: (Session) -> Unit,
    onScreen: (AuthScreen) -> Unit = {},
) {
    val s by vm.state.collectAsStateWithLifecycle()
    val platform = LocalPlatform.current
    LaunchedEffect(s.exit) {
        when (val e = s.exit) {
            is AuthExit.ToLogin -> { vm.exitHandled(); onToLogin(e.notice) }
            is AuthExit.SignedIn -> { vm.exitHandled(); onSignedIn(e.session) }
            null -> Unit
        }
    }
    LaunchedEffect(s.screen) { onScreen(s.screen) }
    LaunchedEffect(s.openUrl) { s.openUrl?.let { platform.openAuth(it); vm.urlOpened() } }

    // Back: Reset → Forgot, the 2FA code step → its first step, else Login.
    BackHandler {
        when {
            s.screen == AuthScreen.ResetPassword -> vm.go(AuthScreen.ForgotPassword)
            s.screen == AuthScreen.LostTwoFactor && s.lost2fa.step == TwoFaStep.Verify -> vm.editLost2fa { it.copy(step = TwoFaStep.Request) }
            s.screen == AuthScreen.Register && s.register.phase == RegisterPhase.Captcha -> vm.editRegister { it.copy(phase = RegisterPhase.Credentials) }
            else -> onToLogin(null)
        }
    }
    val toLogin = { onToLogin(null) }
    val tag = Modifier.testTag("auth-${s.screen.name.lowercase()}").then(modifier)
    when (s.screen) {
        AuthScreen.Register -> RegisterPage(s, vm, tag, toLogin, AppConfig.applicationId)
        AuthScreen.VerifyEmail -> VerifyEmailPage(s, vm, tag, toLogin)
        AuthScreen.ForgotPassword -> ForgotPage(s, vm, tag, toLogin)
        AuthScreen.ResetPassword -> ResetPage(s, vm, tag, toLogin)
        AuthScreen.LostTwoFactor -> LostTwoFaPage(s, vm, tag, toLogin)
    }
}

@Composable
private fun RegisterPage(s: AuthFlowState, vm: AuthFlowViewModel, modifier: Modifier, toLogin: () -> Unit, applicationId: String) {
    val r = s.register
    val c = LocalStColors.current
    AuthPage(
        stringResource(Res.string.auth__register_title), modifier,
        // The question, then the action: only "Sign in" is the link.
        footer = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(Res.string.auth__register_alreadyhaveaccount), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                AuthLink(stringResource(Res.string.auth__register_signin), toLogin, Modifier.testTag("register-to-login"))
            }
        },
    ) {
        when (r.phase) {
            RegisterPhase.Disabled -> NoticeAlert(Msg(res = Res.string.auth__register_registrationdisabled), info = true)
            RegisterPhase.Loading -> Column(Modifier.testTag("register-loading"), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                repeat(3) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        StSkeleton(Modifier.width(96.dp).height(16.dp))
                        StSkeleton(Modifier.fillMaxWidth().height(44.dp))
                    }
                }
                StSkeleton(Modifier.fillMaxWidth().height(44.dp))
            }
            RegisterPhase.Credentials, RegisterPhase.Captcha -> {
                ErrorAlert(s.error)
                if (r.phase == RegisterPhase.Credentials) {
                    AuthField(r.email, { v -> vm.editRegister { it.copy(email = v) } }, stringResource(Res.string.auth__register_emaillabel), "register-email", keyboardType = KeyboardType.Email)
                    AuthField(
                        r.password, { v -> vm.editRegister { it.copy(password = v) } }, stringResource(Res.string.auth__register_passwordlabel), "register-password",
                        placeholder = stringResource(Res.string.auth__register_passwordplaceholder), password = true,
                    )
                    val match = r.confirm.isNotEmpty() && r.password == r.confirm
                    AuthField(
                        r.confirm, { v -> vm.editRegister { it.copy(confirm = v) } }, stringResource(Res.string.auth__register_confirmpasswordlabel), "register-confirm",
                        password = true, last = !r.inviteRequired,
                        trailing = if (match) { { Icon(LucideIcons.Check, null, Modifier.size(16.dp).testTag("confirm-password-match"), tint = c.foreground) } } else null,
                    )
                    if (r.inviteRequired) {
                        AuthField(
                            r.invite, { v -> vm.editRegister { it.copy(invite = v) } }, stringResource(Res.string.auth__register_invitecodelabel), "register-invite",
                            placeholder = stringResource(Res.string.auth__register_invitecodeplaceholder), last = true,
                        )
                    }
                    if (r.legalEnabled) {
                        Column(Modifier.testTag("register-consent"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            ConsentRow(stripTags(stringResource(Res.string.auth__register_consent_termstext)), r.legalAccepted, "consent-terms") { v -> vm.editRegister { it.copy(legalAccepted = v) } }
                            ConsentRow(stringResource(Res.string.auth__register_consent_healthtext), r.healthConsent, "consent-health") { v -> vm.editRegister { it.copy(healthConsent = v) } }
                        }
                    }
                } else {
                    CaptchaQuestion(
                        r.captchaQuestion, Res.string.auth__register_captchafallbackquestion, r.captcha, { v -> vm.editRegister { it.copy(captcha = v) } },
                        stringResource(Res.string.auth__register_captchalabel), "register-captcha", vm::submitRegister,
                    )
                }
                val disabled = r.phase == RegisterPhase.Credentials && !r.canContinue
                Column(verticalArrangement = Arrangement.spacedBy(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    StButton(
                        stringResource(if (r.phase == RegisterPhase.Credentials) Res.string.auth__register_continue else Res.string.auth__register_submit),
                        vm::submitRegister, Modifier.fillMaxWidth().testTag("register-submit"), enabled = !disabled, loading = s.busy,
                    )
                    if (disabled) {
                        Text(stringResource(Res.string.auth__registerflow_hint), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, textAlign = TextAlign.Center, modifier = Modifier.testTag("register-hint"))
                    }
                }
                if (r.showSso) {
                    OrSeparator(stringResource(Res.string.auth__register_or))
                    StButton(
                        stringResource(Res.string.auth__register_signupwithprovider, r.oidc?.label.orEmpty()), { vm.ssoStart(applicationId) },
                        Modifier.fillMaxWidth().testTag("register-sso"), variant = StButtonVariant.Outline,
                    )
                }
            }
        }
    }
}

@Composable
private fun ConsentRow(text: String, checked: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    val c = LocalStColors.current
    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        StCheckbox(checked, onChange, testTag = tag)
        Text(text, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, modifier = Modifier.weight(1f))
    }
}

/** "Resend Code", or "Resend Code (m:ss)" while the server's cooldown runs. */
fun resendLabel(base: String, cooldown: Int): String =
    if (cooldown <= 0) base else "$base (${cooldown / 60}:${(cooldown % 60).toString().padStart(2, '0')})"

@Composable
private fun VerifyEmailPage(s: AuthFlowState, vm: AuthFlowViewModel, modifier: Modifier, toLogin: () -> Unit) {
    val v = s.verify
    AuthPage(
        stringResource(Res.string.auth__verifyemail_title), modifier, stringResource(Res.string.auth__verifyemail_description),
        footer = { AuthLink(stringResource(Res.string.auth__login_backtologin), toLogin, Modifier.testTag("verify-to-login")) },
    ) {
        ErrorAlert(s.error)
        NoticeAlert(s.notice)
        AuthField(
            v.code, { c -> vm.editVerify { it.copy(code = c) } }, stringResource(Res.string.auth__verifyemail_verificationcodelabel), "verify-code",
            keyboardType = KeyboardType.Number, last = true, onDone = vm::submitVerify,
        )
        StButton(stringResource(Res.string.auth__verifyemail_verify), vm::submitVerify, Modifier.fillMaxWidth().testTag("verify-submit"), loading = s.busy)
        v.captchaQuestion?.let { q ->
            CaptchaQuestion(
                q, Res.string.auth__register_captchafallbackquestion, v.captcha, { a -> vm.editVerify { it.copy(captcha = a) } },
                stringResource(Res.string.auth__register_captchalabel), "verify-captcha", vm::resend,
            )
        }
        StButton(
            resendLabel(stringResource(Res.string.auth__verifyemail_resendcode), v.cooldown), vm::resend,
            Modifier.fillMaxWidth().testTag("verify-resend"), variant = StButtonVariant.Outline,
            enabled = v.cooldown == 0, loading = v.resending,
        )
    }
}

@Composable
private fun ForgotPage(s: AuthFlowState, vm: AuthFlowViewModel, modifier: Modifier, toLogin: () -> Unit) {
    val f = s.forgot
    AuthPage(
        stringResource(Res.string.auth__forgotpassword_title), modifier,
        footer = { AuthLink(stringResource(Res.string.auth__login_backtologin), toLogin) },
    ) {
        ErrorAlert(s.error)
        if (f.captchaLoad == CaptchaLoad.Failed) {
            ErrorAlert(Msg(res = Res.string.auth__forgotpassword_failedtoloadcaptcha))
            StButton(stringResource(Res.string.common__ui_errorstate_retry), vm::loadCaptcha, variant = StButtonVariant.Outline)
        }
        AuthField(f.email, { e -> vm.editForgot { it.copy(email = e) } }, stringResource(Res.string.auth__forgotpassword_emaillabel), "forgot-email", keyboardType = KeyboardType.Email)
        when (f.captchaLoad) {
            CaptchaLoad.Loading -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StSkeleton(Modifier.width(80.dp).height(16.dp))
                StSkeleton(Modifier.fillMaxWidth().height(44.dp))
            }
            CaptchaLoad.Ready -> CaptchaQuestion(
                f.captchaQuestion, Res.string.auth__forgotpassword_captchafallbackquestion, f.captcha, { a -> vm.editForgot { it.copy(captcha = a) } },
                stringResource(Res.string.auth__forgotpassword_captchalabel), "forgot-captcha", vm::submitForgot,
                svg = f.captchaSvg, alt = stringResource(Res.string.auth__forgotpassword_captchaalttext),
            )
            CaptchaLoad.Failed -> Unit
        }
        StButton(stringResource(Res.string.auth__forgotpassword_sendresetcode), vm::submitForgot, Modifier.fillMaxWidth().testTag("forgot-submit"), loading = s.busy)
    }
}

@Composable
private fun ResetPage(s: AuthFlowState, vm: AuthFlowViewModel, modifier: Modifier, toLogin: () -> Unit) {
    val r = s.reset
    AuthPage(
        stringResource(Res.string.auth__resetpassword_title), modifier,
        // Where the code went, and a way to get another (a new code needs the captcha again).
        description = when {
            r.codeVerified -> null
            s.forgot.email.isNotBlank() -> stringResource(Res.string.auth__resetpassword_sentto, s.forgot.email.trim())
            else -> stringResource(Res.string.auth__resetpassword_senttounknown)
        },
        footer = {
            AuthLink(stringResource(Res.string.auth__resetpassword_backtologin), toLogin)
            if (!r.codeVerified) AuthLink(stringResource(Res.string.auth__resetpassword_sendnewcode), vm::sendNewResetCode, Modifier.testTag("reset-new-code"))
        },
    ) {
        ErrorAlert(s.error)
        if (!r.codeVerified) {
            AuthField(
                r.code, { c -> vm.editReset { it.copy(code = c) } }, stringResource(Res.string.auth__resetpassword_resetcodelabel), "reset-code",
                keyboardType = KeyboardType.Number, last = true, onDone = vm::submitReset,
            )
        } else {
            AuthField(r.password, { p -> vm.editReset { it.copy(password = p) } }, stringResource(Res.string.auth__resetpassword_newpasswordlabel), "reset-password", password = true)
            AuthField(
                r.confirm, { p -> vm.editReset { it.copy(confirm = p) } }, stringResource(Res.string.auth__resetpassword_confirmpasswordlabel), "reset-confirm",
                password = true, last = true, onDone = vm::submitReset,
            )
        }
        StButton(
            stringResource(if (r.codeVerified) Res.string.auth__resetpassword_submitreset else Res.string.auth__resetpassword_verifycode),
            vm::submitReset, Modifier.fillMaxWidth().testTag("reset-submit"), loading = s.busy,
        )
    }
}

@Composable
private fun LostTwoFaPage(s: AuthFlowState, vm: AuthFlowViewModel, modifier: Modifier, toLogin: () -> Unit) {
    val l = s.lost2fa
    val request = l.step == TwoFaStep.Request
    AuthPage(
        stringResource(Res.string.auth__login_reset2fatitle), modifier,
        stringResource(if (request) Res.string.auth__login_reset2farequestdescription else Res.string.auth__login_reset2faverifydescription),
        footer = { AuthLink(stringResource(Res.string.auth__login_backtologin), toLogin) },
    ) {
        ErrorAlert(s.error)
        if (request) {
            AuthField(l.email, { e -> vm.editLost2fa { it.copy(email = e) } }, stringResource(Res.string.auth__login_emaillabel), "lost2fa-email", keyboardType = KeyboardType.Email)
            AuthField(
                l.password, { p -> vm.editLost2fa { it.copy(password = p) } }, stringResource(Res.string.auth__login_passwordlabel), "lost2fa-password",
                password = true, last = true, onDone = vm::submitLost2fa,
            )
            StButton(stringResource(Res.string.auth__login_sendresetcode), vm::submitLost2fa, Modifier.fillMaxWidth().testTag("lost2fa-submit"), loading = s.busy)
        } else {
            AuthField(
                l.code, { c -> vm.editLost2fa { it.copy(code = c) } }, stringResource(Res.string.auth__login_verificationcodelabel), "lost2fa-code",
                placeholder = stringResource(Res.string.auth__login_verificationcodeplaceholder), keyboardType = KeyboardType.Number, last = true, onDone = vm::submitLost2fa,
            )
            StButton(stringResource(Res.string.auth__login_verifyandremove2fa), vm::submitLost2fa, Modifier.fillMaxWidth().testTag("lost2fa-submit"), loading = s.busy)
        }
    }
}
