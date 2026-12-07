package to.schauer.schautrack.ui.todos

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
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.model.FeaturesPatch
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import kotlinx.io.IOException

enum class DayFeature { Todos, Notes }

data class TodosNotesSettingsState(
    val todos: Boolean,
    val notes: Boolean,
    val toggling: DayFeature? = null,
    val toast: StringResource? = null,
)

/**
 * Settings → the todos and notes switches (L3), through `PATCH /me
 * features`. The switch flips at once, reverts with the web's toast on
 * failure, and hands the server's echo of `/me` to [onMeChanged], so Today's
 * cards appear or disappear with it.
 */
class TodosNotesSettingsViewModel(
    private val me: MeApi,
    initial: Me,
    private val onMeChanged: (Me) -> Unit,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(TodosNotesSettingsState(initial.features.todos, initial.features.notes))
    val state: StateFlow<TodosNotesSettingsState> = _state.asStateFlow()

    /** Takes a newer `/me` (another screen or a settings-change refetch) unless a toggle is in flight. */
    fun sync(m: Me) {
        if (_state.value.toggling == null) _state.update { it.copy(todos = m.features.todos, notes = m.features.notes) }
    }

    fun set(feature: DayFeature, on: Boolean) {
        if (_state.value.toggling != null) return
        val before = _state.value
        _state.update {
            when (feature) {
                DayFeature.Todos -> it.copy(todos = on, toggling = feature)
                DayFeature.Notes -> it.copy(notes = on, toggling = feature)
            }
        }
        val patch = when (feature) {
            DayFeature.Todos -> FeaturesPatch(todos = Optional.Value(on))
            DayFeature.Notes -> FeaturesPatch(notes = Optional.Value(on))
        }
        viewModelScope.launch {
            try {
                val echo = me.patch(MePatch(features = Optional.Value(patch)))
                _state.update { it.copy(todos = echo.features.todos, notes = echo.features.notes, toggling = null) }
                onMeChanged(echo)
            } catch (e: IOException) {
                val failed = if (feature == DayFeature.Todos) Res.string.settings__todo_togglefailed else Res.string.settings__note_togglefailed
                _state.update { before.copy(toggling = null, toast = failed) }
                if (e is ApiException && e.isUnauthorized) onSessionExpired()
            }
        }
    }

    fun consumeToast() = _state.update { it.copy(toast = null) }
}

/** Whether Today shows the todos card: the user's switch for self; the share decides for a friend (the card reads it). */
fun todosCardVisible(me: Me, userId: Long?): Boolean = userId != null || me.features.todos

