package to.schauer.schautrack.ui.day

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.DayTotals
import to.schauer.schautrack.data.Entry
import to.schauer.schautrack.data.EntryForm
import to.schauer.schautrack.data.Me
import to.schauer.schautrack.data.SchautrackApi
import java.time.LocalDate
import java.util.UUID

data class EditorState(
    val form: EntryForm = EntryForm(),
    /** null when creating a new entry. */
    val editing: Entry? = null,
    /** One key per new entry, reused on retry so a timed-out POST cannot log the meal twice. */
    val idempotencyKey: String = UUID.randomUUID().toString(),
    val saving: Boolean = false,
    val estimating: Boolean = false,
    val confidence: String? = null,
    val error: String? = null,
)

data class DayState(
    val date: LocalDate,
    val today: LocalDate,
    val entries: List<Entry> = emptyList(),
    val totals: DayTotals = DayTotals(0, emptyMap()),
    val goal: Int? = null,
    val loading: Boolean = true,
    val error: String? = null,
    val editor: EditorState? = null,
    val readOnly: Boolean = false,
    val autoCalc: Boolean = false,
    val showMacros: Boolean = false,
    val aiAvailable: Boolean = false,
)

/**
 * One day's entries for the signed-in account, or — with [user] set — a linked
 * account's shared entries, read-only. "Today" is the server's `today` in the
 * account's time zone, never the device clock.
 */
class DayViewModel(
    private val api: SchautrackApi,
    me: Me,
    private val user: Long? = null,
    private val onUnauthorized: () -> Unit = {},
) : ViewModel() {

    private val today = LocalDate.parse(me.server.today)
    private val _state = MutableStateFlow(
        DayState(
            date = today,
            today = today,
            goal = if (user == null) me.user.dailyGoal else null,
            readOnly = user != null,
            autoCalc = me.features.autoCalcCalories,
            showMacros = me.features.macros,
            aiAvailable = user == null && me.server.features.aiEstimate && "ai:estimate" in me.token.scopes,
        ),
    )
    val state: StateFlow<DayState> = _state.asStateFlow()
    private var loadJob: Job? = null

    init {
        load()
    }

    fun previousDay() = goTo(_state.value.date.minusDays(1))
    fun nextDay() = goTo(_state.value.date.plusDays(1))
    fun goToToday() = goTo(today)

    /** The goal changed in Settings. */
    fun setGoal(goal: Int?) {
        if (user == null) _state.update { it.copy(goal = goal) }
    }

    private fun goTo(date: LocalDate) {
        _state.update { it.copy(date = date, entries = emptyList(), totals = DayTotals(0, emptyMap())) }
        load()
    }

    fun load() {
        val date = _state.value.date
        loadJob?.cancel()
        _state.update { it.copy(loading = true, error = null) }
        loadJob = viewModelScope.launch {
            try {
                val entries = api.entriesForDay(date.toString(), user)
                if (_state.value.date != date) return@launch
                _state.update { it.copy(entries = entries, totals = DayTotals.of(entries), loading = false) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                _state.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun openNew() {
        if (_state.value.readOnly) return
        _state.update { it.copy(editor = EditorState()) }
    }

    fun openEdit(entry: Entry) {
        if (_state.value.readOnly) return
        _state.update { it.copy(editor = EditorState(form = EntryForm.from(entry), editing = entry)) }
    }

    fun closeEditor() = _state.update { it.copy(editor = null) }

    fun onForm(form: EntryForm) = _state.update { s -> s.copy(editor = s.editor?.copy(form = form, error = null)) }

    fun save() {
        val s = _state.value
        val ed = s.editor ?: return
        if (ed.saving) return
        ed.form.validate(s.autoCalc)?.let { msg -> return setEditor { it.copy(error = msg) } }
        setEditor { it.copy(saving = true, error = null) }
        viewModelScope.launch {
            try {
                val original = ed.editing
                if (original == null) {
                    api.createEntry(ed.form.toCreateBody(s.date.toString(), s.autoCalc), ed.idempotencyKey)
                } else {
                    val patch = ed.form.toPatchBody(original, s.autoCalc)
                    if (patch.isNotEmpty()) api.updateEntry(original.id, patch)
                }
                _state.update { it.copy(editor = null) }
                load()
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                setEditor { it.copy(saving = false, error = e.message) }
            }
        }
    }

    fun delete(entry: Entry) {
        if (_state.value.readOnly) return
        viewModelScope.launch {
            try {
                api.deleteEntry(entry.id)
                _state.update { it.copy(editor = null) }
                load()
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                if (_state.value.editor != null) setEditor { it.copy(error = e.message) }
                else _state.update { it.copy(error = e.message) }
            }
        }
    }

    /** Sends a photo (as a data URI) for an AI estimate and pre-fills the editor with it. */
    fun estimate(imageDataUri: String, context: String? = null) {
        if (_state.value.editor == null) _state.update { it.copy(editor = EditorState()) }
        setEditor { it.copy(estimating = true, error = null) }
        viewModelScope.launch {
            try {
                val est = api.estimate(imageDataUri, context)
                setEditor { ed ->
                    val filled = EntryForm.from(est)
                    ed.copy(
                        estimating = false,
                        confidence = est.confidence,
                        form = filled.copy(name = filled.name.ifBlank { ed.form.name }),
                    )
                }
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                setEditor { it.copy(estimating = false, error = e.message) }
            }
        }
    }

    fun imageFailed(message: String) = setEditor { it.copy(estimating = false, error = message) }

    private fun setEditor(f: (EditorState) -> EditorState) =
        _state.update { s -> s.copy(editor = s.editor?.let(f)) }
}
