package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.sharing.AI_PROVIDERS
import to.schauer.schautrack.ui.sharing.AiSettingsViewModel
import to.schauer.schautrack.ui.sharing.AiState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Settings → AI (L5): the web's AISettings card. Provider (saved on pick),
 * model (saved when the field is left or submitted), API key (saved when
 * committed, shown afterwards only as its last 4), the global-key notice and
 * Clear All. Saved over the session surface; [onStepUp] shows the step-up
 * sheet and retries on success.
 */
@Composable
fun AiSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    onStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: AiSettingsViewModel = viewModel(key = "ai-${apis.hashCode()}") {
        AiSettingsViewModel(apis.account, onStepUp, onSessionExpired, meApi = apis.me, initialAi = me.user.ai)
    }
    val s by vm.state.collectAsStateWithLifecycle()
    val focus = LocalFocusManager.current
    val modelFocus = remember { booleanArrayOf(false) }
    val keyFocus = remember { booleanArrayOf(false) }
    NoticeToasts(vm.notices)

    if (s.loading) {
        StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-ai"), RoundedCornerShape(StRadius.xl))
        return
    }
    if (s.loadError != null) {
        ErrorState(onRetry = vm::retry, modifier = modifier.testTag("settings-ai"), detail = s.loadError)
        return
    }

    val providers = remember { listOf("" to "") + AI_PROVIDERS }
    val defaultLabel = stringResource(Res.string.settings__ai_providerdefault)
    StCard(modifier.testTag("settings-ai"), title = stringResource(Res.string.settings__ai_heading)) {
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            StSelect(
                value = s.provider,
                options = providers.map { (v, l) -> v to (if (v.isEmpty()) defaultLabel else l) },
                onSelect = vm::setProvider,
                label = stringResource(Res.string.settings__ai_provider),
                testTag = "ai-provider",
            )
            StTextField(
                s.model, vm::setModel,
                label = stringResource(Res.string.settings__ai_modellabel),
                placeholder = stringResource(Res.string.settings__ai_modelplaceholder),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { vm.commitModel(); focus.clearFocus() }),
                fieldModifier = Modifier.testTag("ai-model").onFocusLost(modelFocus) { vm.commitModel() },
            )
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StTextField(
                    s.key, vm::setKey,
                    label = stringResource(Res.string.settings__ai_apikeylabel),
                    placeholder = if (s.hasKey) stringResource(Res.string.settings__ai_apikeymaskedplaceholder, s.keyLast4)
                    else stringResource(Res.string.settings__ai_apikeyplaceholder),
                    enabled = !s.savingKey,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done, autoCorrectEnabled = false),
                    keyboardActions = KeyboardActions(onDone = { vm.commitKey(); focus.clearFocus() }),
                    fieldModifier = Modifier.testTag("ai-key").onFocusLost(keyFocus) { vm.commitKey() },
                )
                if (s.hasKey) {
                    StHelperText(stringResource(Res.string.settings__ai_keysavedhint, s.keyLast4), modifier = Modifier.testTag("ai-key-saved"))
                }
                if (s.showGlobalKeyNotice) {
                    StHelperText(stringResource(Res.string.settings__ai_globalkeynotice), modifier = Modifier.testTag("ai-global-notice"))
                }
            }
            if (s.saved) StHelperText(stringResource(Res.string.settings__status_saved), modifier = Modifier.testTag("ai-saved"))
        }
        AiSettingsActions(s, onRemoveKey = vm::clearAll, onWithdraw = vm::withdrawPhotoConsent)
    }
}

/**
 * Review r1 #24: "Remove my API key" (saying what else it resets) or, without a key,
 * "Reset to defaults", instead of an unexplained "Clear All"; and the photo consent
 * with a way to withdraw it.
 */
@Composable
internal fun AiSettingsActions(s: AiState, onRemoveKey: () -> Unit, onWithdraw: () -> Unit) {
    if (s.photoConsentProvider != null) {
        StSeparator()
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StHelperText(
                stringResource(Res.string.settings__ai_consentgiven, s.photoConsentProvider),
                modifier = Modifier.testTag("ai-consent-given"),
            )
            StButton(
                stringResource(Res.string.settings__ai_consentwithdraw), onWithdraw,
                modifier = Modifier.fillMaxWidth().testTag("ai-consent-withdraw"),
                variant = StButtonVariant.Outline, loading = s.withdrawingConsent,
            )
        }
    }
    // With a key the button names it; without one it only resets provider and model.
    if (s.hasKey || s.provider.isNotEmpty() || s.savedModel.isNotEmpty()) {
        StSeparator()
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (s.hasKey) StHelperText(stringResource(Res.string.settings__ai_removekeyhint), modifier = Modifier.testTag("ai-clear-hint"))
            StButton(
                stringResource(if (s.hasKey) Res.string.settings__ai_removekey else Res.string.settings__ai_resetdefaults), onRemoveKey,
                modifier = Modifier.fillMaxWidth().testTag("ai-clear"),
                variant = StButtonVariant.DestructiveOutline, loading = s.clearing,
            )
        }
    }
}

/** Calls [onLost] when the field loses focus after having had it (the web's onBlur); [had] is the remembered flag. */
fun Modifier.onFocusLost(had: BooleanArray, onLost: () -> Unit): Modifier = onFocusChanged { f ->
    if (had[0] && !f.isFocused) onLost()
    had[0] = f.isFocused
}
