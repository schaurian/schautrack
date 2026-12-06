package to.schauer.schautrack.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Link
import to.schauer.schautrack.data.Me
import to.schauer.schautrack.data.SchautrackApi
import to.schauer.schautrack.data.settingsPatch

data class SettingsForm(
    val goal: String = "",
    val weightUnit: String = "kg",
    val timezone: String = "",
)

data class HomeState(
    val me: Me? = null,
    val loading: Boolean = true,
    val error: String? = null,
    val form: SettingsForm = SettingsForm(),
    val saving: Boolean = false,
    val savedMessage: String? = null,
    val settingsError: String? = null,
    val links: List<Link>? = null,
    val linksError: String? = null,
    val signingOut: Boolean = false,
    val signOutNote: String? = null,
    val signedOut: Boolean = false,
)

/**
 * The signed-in shell: loads `GET /me` (which every other screen needs for
 * today's date, goal and features), edits settings, lists friends, signs out.
 */
class HomeViewModel(
    private val api: SchautrackApi,
    /** Revokes the token if it can; returns true when it was revoked server-side. */
    private val revoke: suspend () -> Boolean,
    private val clearLocal: () -> Unit,
) : ViewModel() {

    private val _state = MutableStateFlow(HomeState())
    val state: StateFlow<HomeState> = _state.asStateFlow()

    init {
        loadMe()
    }

    fun loadMe() {
        _state.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val me = api.me()
                _state.update { it.copy(me = me, loading = false, form = formOf(me)) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch expired()
                _state.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun onForm(form: SettingsForm) = _state.update { it.copy(form = form, savedMessage = null, settingsError = null) }

    fun saveSettings() {
        val s = _state.value
        val me = s.me ?: return
        if (s.saving) return
        val goalText = s.form.goal.trim()
        val goal = goalText.toIntOrNull()
        if (goalText.isNotEmpty() && (goal == null || goal <= 0)) {
            return _state.update { it.copy(settingsError = "The daily goal must be a positive whole number.") }
        }
        val patch = settingsPatch(
            dailyGoal = goal.takeIf { it != me.user.dailyGoal },
            clearGoal = goalText.isEmpty() && me.user.dailyGoal != null,
            weightUnit = s.form.weightUnit.takeIf { it != me.user.weightUnit },
            timezone = s.form.timezone.trim().takeIf { it.isNotEmpty() && it != me.user.timezone },
        )
        if (patch.isEmpty()) return _state.update { it.copy(savedMessage = "Nothing to change.") }
        _state.update { it.copy(saving = true, settingsError = null, savedMessage = null) }
        viewModelScope.launch {
            try {
                val updated = api.updateSettings(patch)
                _state.update { it.copy(me = updated, form = formOf(updated), saving = false, savedMessage = "Saved.") }
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch expired()
                _state.update { it.copy(saving = false, settingsError = e.message) }
            }
        }
    }

    fun loadLinks() {
        _state.update { it.copy(linksError = null) }
        viewModelScope.launch {
            try {
                val links = api.links()
                _state.update { it.copy(links = links) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch expired()
                _state.update { it.copy(links = it.links ?: emptyList(), linksError = e.message) }
            }
        }
    }

    fun signOut() {
        if (_state.value.signingOut) return
        _state.update { it.copy(signingOut = true) }
        viewModelScope.launch {
            val revoked = runCatching { revoke() }.getOrDefault(false)
            clearLocal()
            _state.update {
                it.copy(
                    signingOut = false,
                    signedOut = true,
                    signOutNote = if (revoked) null else
                        "Signed out on this device. The app's access token could not be revoked on the server; you can revoke it in the web app under Settings → API tokens.",
                )
            }
        }
    }

    /** The token stopped working (revoked or expired): drop it and go back to sign-in. */
    fun expired() {
        clearLocal()
        _state.update { it.copy(signedOut = true, signOutNote = "Your session has ended. Please sign in again.") }
    }

    private fun formOf(me: Me) = SettingsForm(
        goal = me.user.dailyGoal?.toString().orEmpty(),
        weightUnit = me.user.weightUnit,
        timezone = me.user.timezone,
    )
}
