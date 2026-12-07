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
import to.schauer.schautrack.data.model.TodoDayItem
import kotlinx.io.IOException
import kotlinx.datetime.LocalDate

data class TodosCardState(
    val loading: Boolean = true,
    val items: List<TodoDayItem> = emptyList(),
    /** Friend view: the friend does not share todos with us (403/404 on the day read). */
    val notShared: Boolean = false,
    val failed: Boolean = false,
    /** Ids whose completion write is in flight; a second tap waits for the first. */
    val pending: Set<Long> = emptySet(),
    /** A one-shot toast (string resource), cleared by [TodosCardViewModel.consumeToast]. */
    val toast: StringResource? = null,
) {
    val completed: Int get() = items.count { it.completed }
}

/**
 * Today's todos for [date] (L3). [userId] is the friend being viewed (null =
 * self); [readOnly] turns every write into a no-op. A tick is optimistic, as
 * the web's: the row flips at once and reverts with a toast if the write fails.
 */
class TodosCardViewModel(
    private val todos: TodosApi,
    val date: LocalDate,
    val userId: Long?,
    val readOnly: Boolean,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(TodosCardState())
    val state: StateFlow<TodosCardState> = _state.asStateFlow()

    init {
        load()
    }

    private var shown = false

    /** The card (re)entered the screen: refetch, except the first time (init already loads). */
    fun onShown() {
        if (shown) load() else shown = true
    }

    fun load() {
        viewModelScope.launch {
            try {
                val items = todos.day(date, userId)
                _state.update { it.copy(loading = false, failed = false, notShared = false, items = mergePending(items, it)) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch onSessionExpired()
                val notShared = userId != null && (e.status == 403 || e.status == 404)
                _state.update { it.copy(loading = false, failed = !notShared, notShared = notShared) }
            } catch (_: IOException) {
                _state.update { it.copy(loading = false, failed = true) }
            }
        }
    }

    /** A refetch must not undo a tick whose write is still in flight. */
    private fun mergePending(fresh: List<TodoDayItem>, s: TodosCardState): List<TodoDayItem> {
        if (s.pending.isEmpty()) return fresh
        val local = s.items.associateBy { it.id }
        return fresh.map { f -> if (f.id in s.pending) local[f.id] ?: f else f }
    }

    fun toggle(id: Long) {
        if (readOnly) return
        val s = _state.value
        if (id in s.pending) return
        val before = s.items.firstOrNull { it.id == id } ?: return
        val done = !before.completed
        val optimistic = before.copy(
            completed = done,
            missedSince = null,
            streak = if (done) before.streak + 1 else maxOf(0, before.streak - 1),
        )
        _state.update { st -> st.copy(items = st.items.map { if (it.id == id) optimistic else it }, pending = st.pending + id) }
        viewModelScope.launch {
            try {
                todos.setCompletion(id, date, done)
                _state.update { it.copy(pending = it.pending - id) }
                load() // the server's streak and missed-since are the truth
            } catch (e: IOException) { // ApiException is an IOException
                _state.update { st ->
                    st.copy(
                        items = st.items.map { if (it.id == id) before else it },
                        pending = st.pending - id,
                        toast = Res.string.dashboard__todos_toastupdatefailed,
                    )
                }
                if (e is ApiException && e.isUnauthorized) onSessionExpired()
            }
        }
    }

    fun consumeToast() {
        _state.update { it.copy(toast = null) }
    }
}
