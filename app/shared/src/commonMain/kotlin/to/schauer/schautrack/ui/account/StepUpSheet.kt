package to.schauer.schautrack.ui.account

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.platform.platformApiLevel

/** The redirect the B4 handoff returns to (Decided question 12). */
fun oidcRedirectUri(): String = "${AppConfig.applicationId}:${OidcRedirectBus.PATH}"

/**
 * Confirm it's you (L7) for a call that threw [required]: password (+TOTP),
 * passkey on API 34+, or SSO via the OIDC handoff. [onDone] gets true after a
 * successful step-up (the caller retries once) and false on cancel. The shell
 * shows it for a `StepUpOverlay`. Laid out as the web's StepUpModal.
 */
@Composable
fun StepUpSheet(
    apis: Apis,
    me: Me,
    nav: NavState,
    required: StepUpRequired,
    oidc: OidcRedirectBus,
    onSessionExpired: () -> Unit = {},
    onDone: (Boolean) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val platform = LocalPlatform.current
    val model = remember(required) {
        StepUpModel(
            apis, required, scope, platformApiLevel,
            StepUpSsoSlot(load = { nav.kept(NavState.STEP_UP_SSO_KEY) }, save = { nav.keep(NavState.STEP_UP_SSO_KEY, it) }),
        )
    }
    val s by model.state.collectAsStateWithLifecycle()
    var password by remember(required) { mutableStateOf("") }
    var totp by remember(required) { mutableStateOf("") }

    LaunchedEffect(s.done) { if (s.done) onDone(true) }
    LaunchedEffect(s.sessionExpired) {
        if (s.sessionExpired) {
            onDone(false)
            onSessionExpired()
        }
    }
    // The SSO handoff returns through MainActivity → the bus.
    LaunchedEffect(model) {
        oidc.redirect.collect { r -> if (r != null && model.awaitingOidc) oidc.consume()?.let(model::oidcRedirect) }
    }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(model) {
        // Back from the Custom Tab with nothing delivered: stop the spinner.
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) { model.oidcAbandoned() }
    }

    val c = LocalStColors.current
    val form = s.form
    StSheet(
        onDismissRequest = { onDone(false) },
        title = stringResource(Res.string.common__stepup_title),
        description = stringResource(Res.string.common__stepup_description),
        testTag = "step-up-sheet",
    ) {
        if (s.failed) {
            StAlert(
                null, description = s.error ?: stringResource(Res.string.common__stepup_errors_stepupfailed),
                variant = StAlertVariant.Destructive, modifier = Modifier.testTag("stepup-error"),
            )
        }
        if (form.noMethods) {
            StAlert(null, description = stringResource(Res.string.common__stepup_nomethods), variant = StAlertVariant.Destructive)
        }
        if (form.passkey) {
            StButton(
                stringResource(Res.string.common__stepup_usepasskey),
                { model.passkey { json -> platform.passkeyGet(json) } },
                Modifier.fillMaxWidth().testTag("stepup-passkey"),
                variant = StButtonVariant.Outline, loading = s.busy == StepUpBusy.Passkey, enabled = s.busy == null,
            )
        }
        if (form.oidc) {
            StButton(
                stringResource(Res.string.common__stepup_continuewith, s.provider?.label.orEmpty()),
                { platform.openAuth(model.oidcUrl(oidcRedirectUri())) },
                Modifier.fillMaxWidth().testTag("stepup-oidc"),
                variant = StButtonVariant.Outline, loading = s.busy == StepUpBusy.Oidc, enabled = s.busy == null,
            )
        }
        if (form.password && (form.passkey || form.oidc)) {
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                StSeparator()
                Text(
                    stringResource(Res.string.common__stepup_or), style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                    modifier = Modifier.padding(horizontal = 8.dp),
                )
            }
        }
        if (form.password) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                StTextField(
                    password, { password = it }, label = stringResource(Res.string.common__stepup_password),
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.testTag("stepup-password"), fieldModifier = Modifier.testTag("stepup-password-input"),
                )
                if (form.totp) {
                    StTextField(
                        totp, { totp = it.take(8) }, label = stringResource(Res.string.common__stepup_totplabel),
                        placeholder = stringResource(Res.string.common__stepup_totpplaceholder),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.testTag("stepup-totp"), fieldModifier = Modifier.testTag("stepup-totp-input"),
                    )
                }
                StButton(
                    stringResource(Res.string.common__stepup_continue), { model.password(password, totp) },
                    Modifier.fillMaxWidth().testTag("stepup-submit"),
                    loading = s.busy == StepUpBusy.Password, enabled = s.busy == null && password.isNotEmpty(),
                )
            }
        }
        Row {
            StButton(
                stringResource(Res.string.common__stepup_cancel), { onDone(false) },
                Modifier.fillMaxWidth().testTag("stepup-cancel"), variant = StButtonVariant.Outline,
            )
        }
    }
}
