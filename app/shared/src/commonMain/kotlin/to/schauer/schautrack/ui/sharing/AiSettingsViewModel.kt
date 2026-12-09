package to.schauer.schautrack.ui.sharing

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.AccountApi
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.http.SessionExpired
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.AiUsage
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SessionUser
import kotlinx.io.IOException

/** The web's provider Select: "" is Default (the server's or no provider). */
val AI_PROVIDERS = listOf("openai" to "OpenAI", "claude" to "Claude", "gemini" to "Google Gemini", "ollama" to "Ollama")

data class AiState(
    val loading: Boolean = true,
    val loadError: String? = null,
    /** "" = Default. */
    val provider: String = "",
    val model: String = "",
    /** What the server holds for the model, to skip a save when it did not change. */
    val savedModel: String = "",
    /** The key being typed; never the stored one (the server only reveals its last 4). */
    val key: String = "",
    val hasKey: Boolean = false,
    val keyLast4: String = "",
    val hasGlobalKey: Boolean = false,
    /** Not editable (the web has no field for it) but sent back on every save, which would otherwise null it. */
    val dailyLimit: Int? = null,
    val savingKey: Boolean = false,
    val clearing: Boolean = false,
    /** The last provider/model save went through (review r1 #24: the card had no saved state). */
    val saved: Boolean = false,
    /** Who photos go to with the user's consent ("OpenAI"), or null: no consent on file to withdraw. */
    val photoConsentProvider: String? = null,
    val withdrawingConsent: Boolean = false,
) {
    /** The web's notice: the instance has a global key and the user has none of their own. */
    val showGlobalKeyNotice: Boolean get() = !hasKey && hasGlobalKey
}

/**
 * Settings → AI over the session surface (`POST /settings/ai`, Decided
 * question 8). As on the web, provider and model save on their own and the
 * key saves only when committed (never a half-typed key). The handler
 * rewrites provider, model AND daily limit on every save, so each save sends
 * all three; the key is sent only when one was typed (an empty key with the
 * same provider must not clear the stored one).
 */
class AiSettingsViewModel(
    private val account: AccountApi,
    private val onStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    private val onSessionExpired: () -> Unit,
    /** v1 /me, for withdrawing photo consent; null hides the row. */
    private val meApi: MeApi? = null,
    initialAi: AiUsage? = null,
) : ViewModel() {
    private val _state = MutableStateFlow(AiState(photoConsentProvider = initialAi?.consentedProvider()))
    val state: StateFlow<AiState> = _state.asStateFlow()

    private val _notices = MutableSharedFlow<Notice>(extraBufferCapacity = 8, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val notices: SharedFlow<Notice> = _notices.asSharedFlow()

    init {
        viewModelScope.launch { load() }
    }

    fun retry() {
        _state.update { it.copy(loading = true, loadError = null) }
        viewModelScope.launch { load() }
    }

    private suspend fun load() {
        try {
            apply(account.settings().user)
        } catch (e: SessionExpired) {
            onSessionExpired()
        } catch (e: IOException) {
            _state.update { if (it.loading) it.copy(loading = false, loadError = e.message ?: "") else it }
        }
    }

    private suspend fun refreshKeyState() {
        try {
            val u = account.settings().user
            _state.update { it.copy(hasKey = u.hasAiKey, keyLast4 = u.aiKeyLast4, hasGlobalKey = u.hasGlobalAiKey, dailyLimit = u.aiDailyLimit) }
        } catch (_: IOException) {
            // The save went through; the key hint updates on the next load.
        }
    }

    private fun apply(u: SessionUser) = _state.update {
        it.copy(
            loading = false, loadError = null,
            provider = u.preferredAiProvider?.takeIf { p -> AI_PROVIDERS.any { (v, _) -> v == p } }.orEmpty(),
            model = u.aiModel.orEmpty(), savedModel = u.aiModel.orEmpty(),
            hasKey = u.hasAiKey, keyLast4 = u.aiKeyLast4, hasGlobalKey = u.hasGlobalAiKey,
            dailyLimit = u.aiDailyLimit,
        )
    }

    fun setProvider(p: String) {
        if (p == _state.value.provider) return
        _state.update { it.copy(provider = p) }
        save(Res.string.common__errors_failedtosave)
    }

    fun setModel(m: String) = _state.update { it.copy(model = m) }

    /** Saves the model when the field is left or submitted, if it changed. */
    fun commitModel() {
        val s = _state.value
        if (s.model.trim() == s.savedModel.trim()) return
        save(Res.string.common__errors_failedtosave)
    }

    fun setKey(k: String) = _state.update { it.copy(key = k) }

    /** Saves a typed key (on leaving the field or Done); a blank field does nothing. */
    fun commitKey() {
        val s = _state.value
        if (s.key.isBlank() || s.savingKey) return
        _state.update { it.copy(savingKey = true) }
        save(Res.string.settings__ai_keysavefailed, withKey = true, success = Res.string.settings__ai_keysaved)
    }

    /** Withdraws photo consent; the next photo estimate asks again. */
    fun withdrawPhotoConsent() {
        val me = meApi ?: return
        if (_state.value.withdrawingConsent) return
        _state.update { it.copy(withdrawingConsent = true) }
        viewModelScope.launch {
            try {
                val after = me.patch(MePatch(aiPhotoConsent = Optional.Value(false)))
                _state.update { it.copy(withdrawingConsent = false, photoConsentProvider = after.user.ai.consentedProvider()) }
                _notices.tryEmit(Notice(null, Res.string.settings__ai_consentwithdrawn))
            } catch (e: Exception) {
                _state.update { it.copy(withdrawingConsent = false) }
                if (e is ApiException && e.isUnauthorized) onSessionExpired()
                else _notices.tryEmit(Notice(null, Res.string.common__errors_failedtosave))
            }
        }
    }

    fun clearAll() {
        if (_state.value.clearing) return
        _state.update { it.copy(clearing = true) }
        viewModelScope.launch { runClear() }
    }

    private suspend fun runClear() {
        try {
            account.aiSettings(AiSettingsInput(clearSettings = Optional.Value("true")))
            _state.update { it.copy(clearing = false, provider = "", model = "", savedModel = "", key = "", hasKey = false, keyLast4 = "", dailyLimit = null, saved = false) }
            _notices.tryEmit(Notice(null, Res.string.settings__ai_settingscleared))
        } catch (e: IOException) {
            _state.update { it.copy(clearing = false) }
            handle(e, Res.string.settings__ai_clearfailed) { clearAll() }
        }
    }

    /** The body of a non-clear save: the current provider, model and limit, plus the key when [withKey]. */
    fun body(withKey: Boolean): AiSettingsInput {
        val s = _state.value
        return AiSettingsInput(
            provider = Optional.Value(s.provider),
            key = if (withKey) Optional.Value(s.key.trim()) else Optional.Absent,
            model = Optional.Value(s.model.trim()),
            dailyLimit = Optional.Value(s.dailyLimit?.toString().orEmpty()),
        )
    }

    private fun save(failure: StringResource, withKey: Boolean = false, success: StringResource? = null) {
        val input = body(withKey)
        viewModelScope.launch {
            try {
                account.aiSettings(input)
                if (withKey) _state.update { it.copy(key = "", savingKey = false) }
                _state.update { it.copy(savedModel = input.model.orElse("").orEmpty(), saved = true) }
                if (success != null) _notices.tryEmit(Notice(null, success))
                // The server may have dropped the key on a provider switch: show what it holds now,
                // without touching the fields the user may be typing in meanwhile.
                refreshKeyState()
            } catch (e: IOException) {
                if (withKey) _state.update { it.copy(savingKey = false) }
                handle(e, failure) { save(failure, withKey, success) }
            }
        }
    }

    private fun handle(e: IOException, fallback: StringResource, retry: () -> Unit) {
        when (e) {
            is StepUpRequired -> onStepUp(e, retry)
            is SessionExpired -> onSessionExpired()
            else -> _notices.tryEmit(Notice((e as? ApiException)?.message?.takeIf { it.isNotBlank() }, fallback))
        }
    }
}

/** The provider the user agreed to send photos to, if that is still the provider in force. */
private fun AiUsage.consentedProvider(): String? = provider?.takeIf { photoConsent }
