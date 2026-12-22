package to.schauer.schautrack.ui.notes

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.NotesApi
import to.schauer.schautrack.data.model.Me
import kotlinx.io.IOException
import kotlinx.datetime.LocalDate

/** The web's note limit (the textarea's maxLength); the counter turns destructive past 9 500. */
const val NOTE_MAX = 10_000
const val NOTE_WARN = 9_500

/** The counter shows only from here, near the limit: a permanent "0 / 10000" was noise (design review r1 #10). */
const val NOTE_COUNTER_FROM = 9_000

fun noteCounterVisible(length: Int): Boolean = length >= NOTE_COUNTER_FROM

/** Plan L3: autosave this long after the last keystroke. */
const val NOTE_DEBOUNCE_MS = 800L

/** Whether Today shows the note card: the user's switch for self; for a friend the share decides (the card reads it). */
fun noteCardVisible(me: Me, userId: Long?): Boolean = userId != null || me.features.notes

data class NoteState(
    val loading: Boolean = true,
    val text: String = "",
    val saving: Boolean = false,
    /** Friend view: the friend does not share notes with us. */
    val notShared: Boolean = false,
    val failed: Boolean = false,
    /** One-shot toast, cleared by [NoteViewModel.consumeToast]: "Saved" or the save failure. */
    val toast: StringResource? = null,
)

/**
 * The day's note (L3) for [date]; read-only for a friend ([userId] non-null)
 * or when [readOnly].
 *
 * Saving: [NOTE_DEBOUNCE_MS] after the last keystroke, and at once on
 * [flush] — the one leave path, which the card calls when it leaves the
 * screen and when the app stops. Writes run in [saveScope], which outlives
 * the card and this ViewModel, one at a time, so an older text can never land
 * after a newer one; every write goes to this ViewModel's own [date].
 */
class NoteViewModel(
    private val notes: NotesApi,
    val date: LocalDate,
    val userId: Long?,
    val readOnly: Boolean,
    private val saveScope: CoroutineScope = AppSaveScope,
    private val debounceMs: Long = NOTE_DEBOUNCE_MS,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(NoteState())
    val state: StateFlow<NoteState> = _state.asStateFlow()

    private val writes = Mutex()
    private var debounce: Job? = null

    /** What the server holds, as far as we know. */
    private var lastSaved: String = ""

    /** Typed and not yet confirmed saved: a refetch must not overwrite it. */
    private val dirty: Boolean get() = _state.value.text != lastSaved

    init {
        load()
    }

    private var shown = false

    /** The card (re)entered the screen: refetch, except the first time (init already loads). */
    fun onShown() {
        if (shown) load() else shown = true
    }

    /** Fetches the note; skipped while there are unsaved keystrokes. */
    fun load() {
        viewModelScope.launch {
            try {
                val note = notes.get(date, userId)
                if (dirty && !_state.value.loading) return@launch
                lastSaved = note.content
                _state.update { it.copy(loading = false, failed = false, notShared = false, text = note.content) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch onSessionExpired()
                val notShared = userId != null && (e.status == 403 || e.status == 404)
                _state.update { it.copy(loading = false, failed = !notShared, notShared = notShared) }
            } catch (_: IOException) {
                _state.update { it.copy(loading = false, failed = true) }
            }
        }
    }

    fun onTextChange(text: String) {
        if (readOnly || userId != null || _state.value.loading) return
        val t = text.take(NOTE_MAX)
        _state.update { it.copy(text = t) }
        debounce?.cancel()
        debounce = viewModelScope.launch {
            delay(debounceMs)
            save(t)
        }
    }

    /** Leaving: saves pending text now instead of waiting for the debounce; the save's job, null when nothing was pending. */
    fun flush(): Job? {
        debounce?.cancel()
        debounce = null
        return if (dirty) save(_state.value.text) else null
    }

    private fun save(content: String): Job = saveScope.launch { write(content) }

    /**
     * The note sheet's Save (design review r1 #10: one "Add a note" sheet on
     * every platform): writes [content] now; [onDone] gets whether it landed,
     * so the sheet closes only on success and keeps the draft otherwise.
     */
    fun saveNow(content: String, onDone: (Boolean) -> Unit) {
        if (readOnly || userId != null || _state.value.loading) return
        val t = content.take(NOTE_MAX)
        debounce?.cancel()
        debounce = null
        saveScope.launch {
            val ok = write(t)
            if (ok) _state.update { it.copy(text = t) }
            onDone(ok)
        }
    }

    /** One write at a time, so an older text never lands after a newer one. True when [content] is saved. */
    private suspend fun write(content: String): Boolean = writes.withLock {
        if (content == lastSaved) return@withLock true
        _state.update { it.copy(saving = true) }
        try {
            notes.put(date, content)
            lastSaved = content
            _state.update { it.copy(saving = false, toast = Res.string.settings__status_saved) }
            true
        } catch (e: IOException) {
            _state.update { it.copy(saving = false, toast = Res.string.dashboard__notes_toastsavefailed) }
            if (e is ApiException && e.isUnauthorized) onSessionExpired()
            false
        }
    }

    fun consumeToast() = _state.update { it.copy(toast = null) }

    companion object {
        /** Survives the card and the ViewModel so a leave-time write completes. */
        val AppSaveScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    }
}
