package to.schauer.schautrack.ui.login

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.util.Consumer
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.delay
import to.schauer.schautrack.R
import to.schauer.schautrack.ui.auth.AuthFlowContent
import to.schauer.schautrack.ui.auth.AuthFlowViewModel
import to.schauer.schautrack.ui.auth.AuthField
import to.schauer.schautrack.ui.auth.AuthLink
import to.schauer.schautrack.ui.auth.AuthPage
import to.schauer.schautrack.ui.auth.CaptchaQuestion
import to.schauer.schautrack.ui.auth.ErrorAlert
import to.schauer.schautrack.ui.auth.Msg
import to.schauer.schautrack.ui.auth.NoticeAlert
import to.schauer.schautrack.ui.auth.OrSeparator
import to.schauer.schautrack.ui.auth.deviceTimezone
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.shell.AuthScreen
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.shell.openInBrowser
import to.schauer.schautrack.ui.theme.LocalStColors

// App-only wording (the web has no server field and no web-version link).
// Listed in the L6 PR for the coordinator to move into strings_app.xml.
private const val SERVER_LABEL = "Server"
private const val SERVER_HELP = "Your Schautrack server, e.g. https://schautrack.example.org"
private const val OPEN_WEB = "Open web version"
private const val OPEN_WEB_SUGGESTED = "Open the web version instead"

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

/**
 * Login, as the web's: the guest header, then the "Log In" card with email
 * and password (plus the app's server field), the captcha and 2FA steps,
 * "Sign in with passkey" (Android 14+) and SSO under an "or", and the footer
 * links to Forgot password, Lost authenticator and Create account. The
 * pre-auth screens open here, on this screen's client.
 */
@Composable
fun LoginScreen(vm: LoginViewModel, notice: String?, onOpenWeb: (server: String) -> Unit) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val activity = context.findActivity()
    val applicationId = context.packageName

    // The SSO verifier lives in saved state (process death while the Custom Tab is open).
    val holder: OidcHandoffHolder = viewModel(key = "login-oidc") { OidcHandoffHolder(createSavedStateHandle()) }
    remember(vm) { vm.attachHandoff(holder.handoff); true }

    // Pre-auth screens opened from here run on this screen's client (one cookie jar).
    var sub by rememberSaveable { mutableStateOf<AuthScreen?>(null) }
    var flowNonce by rememberSaveable { mutableIntStateOf(0) }
    val open: (AuthScreen) -> Unit = { screen -> if (vm.clientForFlow() != null) { flowNonce++; sub = screen } }
    LaunchedEffect(s.stage) { if (s.stage == LoginStage.EmailCode && sub == null) open(AuthScreen.VerifyEmail) }

    val flowVm: AuthFlowViewModel? = sub?.let { start ->
        viewModel(key = "login-flow-${System.identityHashCode(vm)}-$flowNonce") {
            val (client, server) = vm.clientForFlow() ?: (null to "")
            AuthFlowViewModel(
                auth = requireNotNull(client) { "no server" }, server = server, start = start, timezone = deviceTimezone(),
                handoff = holder.handoff, prefillEmail = s.email,
                prefillPassword = if (start == AuthScreen.LostTwoFactor) s.password else "",
                finish = { a -> vm.finishOn(a, server) },
            )
        }
    }

    // The handoff's redirect: checked by OidcRedirectBus (this app's scheme and path only).
    val bus = remember(applicationId) { OidcRedirectBus(applicationId) }
    val currentFlow by rememberUpdatedState(flowVm)
    val deliver: (Intent?) -> Unit = { intent ->
        if (bus.offer(intent?.data)) bus.consume()?.let { r -> currentFlow?.onOidcRedirect(r) ?: vm.onOidcRedirect(r) }
    }
    val deliverNow by rememberUpdatedState(deliver)
    LaunchedEffect(Unit) { deliverNow(activity?.intent) }
    DisposableEffect(activity) {
        val listener = Consumer<Intent> { deliverNow(it) }
        (activity as? ComponentActivity)?.addOnNewIntentListener(listener)
        onDispose { (activity as? ComponentActivity)?.removeOnNewIntentListener(listener) }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.ssoReturned() }

    // What the server offers besides passwords, for the server being typed.
    LaunchedEffect(s.server) { delay(400); vm.loadAuthInfo() }
    LaunchedEffect(s.openUrl) { s.openUrl?.let { openInBrowser(context, it); vm.urlOpened() } }
    LaunchedEffect(s.passkeyRequest) {
        val request = s.passkeyRequest ?: return@LaunchedEffect
        try {
            val result = CredentialManager.create(context).getCredential(
                activity ?: context, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(request))),
            )
            val credential = result.credential as? PublicKeyCredential
            if (credential == null) vm.passkeyFailed(null, cancelled = false) else vm.passkeyResult(credential.authenticationResponseJson)
        } catch (_: GetCredentialCancellationException) {
            vm.passkeyFailed(null, cancelled = true)
        } catch (_: GetCredentialException) {
            vm.passkeyFailed(null, cancelled = false)
        }
    }

    if (flowVm != null) {
        AuthFlowContent(
            flowVm,
            onToLogin = { msg ->
                sub = null
                if (s.stage == LoginStage.EmailCode) vm.restart()
                if (msg != null) vm.showNotice(msg.text, msg.res)
            },
            onSignedIn = { session -> sub = null; vm.signedInElsewhere(session) },
        )
        return
    }

    BackHandler(enabled = s.stage == LoginStage.Totp) { vm.restart() }
    LoginPage(s, vm, notice, onOpen = open, onOpenWeb = onOpenWeb, applicationId = applicationId)
}

@Composable
private fun LoginPage(
    s: LoginState,
    vm: LoginViewModel,
    notice: String?,
    onOpen: (AuthScreen) -> Unit,
    onOpenWeb: (String) -> Unit,
    applicationId: String,
) {
    val c = LocalStColors.current
    val totp = s.stage == LoginStage.Totp
    AuthPage(
        stringResource(R.string.auth__login_title),
        Modifier.testTag("login-screen"),
        onLogin = { if (totp) vm.restart() },
        onRegister = { onOpen(AuthScreen.Register) },
        footer = {
            if (!totp) {
                AuthLink(stringResource(R.string.auth__login_forgotpassword), { onOpen(AuthScreen.ForgotPassword) }, Modifier.testTag("login-forgot"))
            } else {
                // The server's `canReset2fa` (SMTP configured) does not reach the app's client;
                // the link is always offered and the server answers when email is off.
                AuthLink(stringResource(R.string.auth__login_lostauthenticator), { onOpen(AuthScreen.LostTwoFactor) }, Modifier.testTag("login-lost2fa"))
            }
            AuthLink(stringResource(R.string.auth__login_createaccount), { onOpen(AuthScreen.Register) }, Modifier.testTag("login-register"))
        },
        below = {
            StButton(
                if (s.suggestWeb) OPEN_WEB_SUGGESTED else OPEN_WEB, { onOpenWeb(s.server) },
                Modifier.testTag("login-open-web"), variant = StButtonVariant.Link,
            )
        },
    ) {
        notice?.let { NoticeAlert(Msg(it), Modifier.testTag("login-notice"), info = true) }
        ErrorAlert(Msg(s.error, s.errorRes))
        NoticeAlert(Msg(s.notice, s.noticeRes))

        if (!totp) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AuthField(s.server, vm::onServer, SERVER_LABEL, "login-server", keyboardType = KeyboardType.Uri, enabled = !s.busy)
                StHelperText(SERVER_HELP)
            }
            AuthField(s.email, vm::onEmail, stringResource(R.string.auth__login_emaillabel), "login-email", keyboardType = KeyboardType.Email, enabled = !s.busy)
            AuthField(
                s.password, vm::onPassword, stringResource(R.string.auth__login_passwordlabel), "login-password",
                password = true, last = s.captchaQuestion == null, onDone = vm::submit, enabled = !s.busy,
            )
            s.captchaQuestion?.let { q ->
                CaptchaQuestion(q, R.string.auth__login_captchafallbackquestion, s.captchaAnswer, vm::onCaptcha, stringResource(R.string.auth__login_captchalabel), "login-captcha", vm::submit)
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AuthField(
                    s.code, vm::onCode, stringResource(R.string.auth__login_twofactorcodelabel), "login-code",
                    keyboardType = KeyboardType.Number, last = true, onDone = vm::submit, enabled = !s.busy,
                )
                Text(stringResource(R.string.auth__login_backupcodehint), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
        }
        StButton(
            stringResource(if (totp) R.string.auth__login_verify else R.string.auth__login_submit), vm::submit,
            Modifier.fillMaxWidth().testTag("login-submit"), loading = s.busy && !s.passkeyBusy,
            enabled = !s.passkeyBusy,
        )

        val info = s.authInfo
        val passkey = info != null && showPasskeyButton(info.passkeysEnabled)
        val sso = info?.oidc
        if (!totp && (passkey || sso != null)) {
            OrSeparator(stringResource(R.string.auth__login_or))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (passkey) {
                    StButton(
                        stringResource(R.string.auth__login_signinwithpasskey), vm::passkeyStart,
                        Modifier.fillMaxWidth().testTag("login-passkey"), variant = StButtonVariant.Outline,
                        loading = s.passkeyBusy, enabled = !s.busy, icon = LucideIcons.Lock,
                    )
                }
                if (sso != null) {
                    StButton(
                        stringResource(R.string.auth__login_signinwithprovider, sso.label), { vm.ssoStart(applicationId) },
                        Modifier.fillMaxWidth().testTag("login-sso"), variant = StButtonVariant.Outline,
                        loading = s.ssoWaiting, enabled = !s.busy,
                    )
                }
            }
        }
    }
}
