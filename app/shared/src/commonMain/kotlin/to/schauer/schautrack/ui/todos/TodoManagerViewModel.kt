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
import to.schauer.schautrack.data.api.TodosApi
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Schedule
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.TodoPatch
import kotlinx.io.IOException

/** The web's todo limits: name ≤ 100 characters (the server truncates the same). */
const val TODO_NAME_MAX = 100

/** The web's default when switching to specific days: Monday to Friday. */
val WORKDAYS = setOf(1, 2, 3, 4, 5)

/**
 * One todo definition being added or edited, as the web's manager form holds
 * it. [days] are ISO weekdays (1 = Monday … 7 = Sunday) and matter only when
 * not [daily]; [time] is HH:MM or null.
 */
data class TodoForm(
    val name: String = "",
    val daily: Boolean = true,
    val days: Set<Int> = emptySet(),
    val time: String? = null,
) {
    val valid: Boolean get() = name.isNotBlank() && (daily || days.isNotEmpty())

    fun schedule(): Schedule = if (daily) Schedule.Daily else Schedule.weekdays(days)

    fun withDaily(): TodoForm = copy(daily = true)

    /** Switching to specific days keeps the chosen days, or starts from Monday–Friday. */
    fun withWeekdays(): TodoForm = copy(daily = false, days = days.ifEmpty { WORKDAYS })

    /** Toggles [day]; the last selected day cannot be removed (the web ignores that tap). */
    fun toggleDay(day: Int): TodoForm {
        val next = if (day in days) days - day else days + day
        return if (next.isEmpty()) this else copy(days = next)
    }

    companion object {
        fun of(t: Todo) = TodoForm(
            name = t.name,
            daily = t.schedule.type != "weekdays",
            days = t.schedule.days.orEmpty().toSet(),
            time = t.timeOfDay,
        )
    }
}

data class TodoManagerState(
    val loading: Boolean = true,
    val failed: Boolean = false,
    val todos: List<Todo> = emptyList(),
    /** The add form when open. */
    val adding: TodoForm? = null,
    val editingId: Long? = null,
    val editing: TodoForm = TodoForm(),
    val saving: Boolean = false,
    val toast: StringResource? = null,
)

/**
 * Todo definitions (L3): list, add, edit, remove — the web's TodoManager.
 * [onChanged] runs after every successful write so Today's card refetches.
 */
class TodoManagerViewModel(
    private val todos: TodosApi,
    private val onChanged: () -> Unit = {},
    private val onSessionExpired: () -> Unit = {},
    private val newKey: () -> String = { kotlin.uuid.Uuid.random().toString() },
) : ViewModel() {

    private val _state = MutableStateFlow(TodoManagerState())
    val state: StateFlow<TodoManagerState> = _state.asStateFlow()

    /** One key per add attempt: a retry of the same form replays, a new form gets a new key. */
    private var createKey: String = newKey()

    init {
        load()
    }

    fun load() {
        viewModelScope.launch {
            try {
                val list = todos.list()
                _state.update { it.copy(loading = false, failed = false, todos = list) }
            } catch (e: IOException) {
                if (e is ApiException && e.isUnauthorized) return@launch onSessionExpired()
                _state.update { it.copy(loading = false, failed = true) }
            }
        }
    }

    fun startAdd() = _state.update { it.copy(adding = TodoForm()) }
    fun cancelAdd() = _state.update { it.copy(adding = null) }
    fun updateAdd(f: (TodoForm) -> TodoForm) = _state.update { s -> s.copy(adding = s.adding?.let(f)) }

    fun startEdit(t: Todo) = _state.update { it.copy(editingId = t.id, editing = TodoForm.of(t)) }
    fun cancelEdit() = _state.update { it.copy(editingId = null) }
    fun updateEdit(f: (TodoForm) -> TodoForm) = _state.update { it.copy(editing = f(it.editing)) }

    fun create() {
        val form = _state.value.adding ?: return
        if (!form.valid || _state.value.saving) return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            val body = TodoInput(
                name = form.name.trim(),
                schedule = form.schedule(),
                timeOfDay = form.time?.let { Optional.Value(it) } ?: Optional.Absent,
            )
            write(Res.string.dashboard__todos_toastcreatefailed) {
                todos.create(body, createKey)
                createKey = newKey()
                _state.update { it.copy(adding = null) }
            }
        }
    }

    fun saveEdit() {
        val id = _state.value.editingId ?: return
        val form = _state.value.editing
        if (!form.valid || _state.value.saving) return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            val patch = TodoPatch(
                name = Optional.Value(form.name.trim()),
                schedule = Optional.Value(form.schedule()),
                timeOfDay = Optional.Value(form.time),
            )
            write(Res.string.dashboard__todos_toastupdatefailed) {
                todos.update(id, patch)
                _state.update { it.copy(editingId = null) }
            }
        }
    }

    fun delete(id: Long) {
        if (_state.value.saving) return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            write(Res.string.dashboard__todos_toastdeletefailed) {
                todos.delete(id)
                if (_state.value.editingId == id) _state.update { it.copy(editingId = null) }
            }
        }
    }

    private suspend fun write(failed: StringResource, block: suspend () -> Unit) {
        try {
            block()
            _state.update { it.copy(saving = false) }
            onChanged()
            load()
        } catch (e: IOException) {
            _state.update { it.copy(saving = false, toast = failed) }
            if (e is ApiException && e.isUnauthorized) onSessionExpired()
        }
    }

    fun consumeToast() = _state.update { it.copy(toast = null) }
}
