package to.schauer.schautrack.ui.sharing

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.LinksApi
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.data.model.SharesPatch
import kotlinx.io.IOException

/** A toast for the section: the server's own message when it sent one, else the web's fallback copy. */
data class Notice(val text: String?, val fallback: StringResource)

/** The five categories a link shares, in the web's order, with the web's labels. */
enum class ShareCategory(val key: String, val label: StringResource) {
    Nutrition("nutrition", Res.string.settings__link_share_nutrition),
    Weight("weight", Res.string.settings__link_share_weight),
    Todos("todos", Res.string.settings__link_share_todos),
    Notes("notes", Res.string.settings__link_share_notes),
    SavedFoods("savedfoods", Res.string.settings__link_share_savedfoods),
    ;

    fun of(s: Shares): Boolean = when (this) {
        Nutrition -> s.nutrition
        Weight -> s.weight
        Todos -> s.todos
        Notes -> s.notes
        SavedFoods -> s.savedfoods
    }

    fun set(s: Shares, on: Boolean): Shares = when (this) {
        Nutrition -> s.copy(nutrition = on)
        Weight -> s.copy(weight = on)
        Todos -> s.copy(todos = on)
        Notes -> s.copy(notes = on)
        SavedFoods -> s.copy(savedfoods = on)
    }

    /** A patch carrying this one category and nothing else: the others stay as the server has them. */
    fun patch(on: Boolean): SharesPatch = when (this) {
        Nutrition -> SharesPatch(nutrition = Optional.Value(on))
        Weight -> SharesPatch(weight = Optional.Value(on))
        Todos -> SharesPatch(todos = Optional.Value(on))
        Notes -> SharesPatch(notes = Optional.Value(on))
        SavedFoods -> SharesPatch(savedfoods = Optional.Value(on))
    }
}

data class SharingState(
    val loading: Boolean = true,
    /** The first load failed (ErrorState with retry); later failures keep the data and toast. */
    val loadError: String? = null,
    val links: Links = Links(),
    val email: String = "",
    val sending: Boolean = false,
    /** The link whose label is being edited inline, and the draft. */
    val editing: Long? = null,
    val labelDraft: String = "",
    /** The link awaiting the Unlink confirmation. */
    val confirmUnlink: Link? = null,
    val unlinking: Boolean = false,
    /** Link requests with an Accept, Decline or Cancel in flight: their buttons are off. */
    val busyRequests: Set<Long> = emptySet(),
) {
    /** The web hides the invite form when every slot is taken. */
    val canInvite: Boolean get() = links.availableSlots > 0
}

/**
 * Settings → Sharing over v1 `/links` and `/link-requests` (links:write):
 * invite by email, accept / decline incoming, cancel outgoing, label, the
 * per-category shares of MY direction, unlink. Every change refetches the
 * list; so does every `link-*` event (payloads are never trusted).
 */
class SharingViewModel(
    private val api: LinksApi,
    private val newKey: () -> String = { kotlin.uuid.Uuid.random().toString() },
) : ViewModel() {
    private val _state = MutableStateFlow(SharingState())
    val state: StateFlow<SharingState> = _state.asStateFlow()

    private val _notices = MutableSharedFlow<Notice>(extraBufferCapacity = 8, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val notices: SharedFlow<Notice> = _notices.asSharedFlow()

    init {
        viewModelScope.launch { refresh() }
    }

    /** Refetches on every `link-*` event (link-change, link-label-change, link-shares-change) and on a resync. */
    fun watch(events: Flow<ServerEvent>) {
        // The ViewModel outlives an activity recreation and is asked again: one collector per flow.
        if (watching === events) return
        watchJob?.cancel()
        watching = events
        watchJob = viewModelScope.launch { events.collect { if (it.name.startsWith("link-") || it.isResync) refresh() } }
    }
    private var watching: Flow<ServerEvent>? = null
    private var watchJob: Job? = null

    fun retry() {
        _state.update { it.copy(loading = true, loadError = null) }
        viewModelScope.launch { refresh() }
    }

    suspend fun refresh() {
        try {
            val l = api.links()
            _state.update { it.copy(loading = false, loadError = null, links = l) }
        } catch (e: IOException) {
            _state.update { if (it.loading) it.copy(loading = false, loadError = e.message ?: "") else it }
        }
    }

    fun setEmail(v: String) = _state.update { it.copy(email = v) }

    fun sendRequest() {
        val s = _state.value
        val email = s.email.trim()
        if (!s.canInvite || s.sending || email.isEmpty()) return
        _state.update { it.copy(sending = true) }
        viewModelScope.launch {
            val ok = guarded(Res.string.settings__link_requestfailed) { api.request(email, newKey()) }
            _state.update { it.copy(sending = false, email = if (ok) "" else it.email) }
            if (ok) refresh()
        }
    }

    fun accept(requestId: Long) = respond(requestId, Res.string.settings__link_respondfailed) { api.accept(requestId, newKey()) }

    fun decline(requestId: Long) = respond(requestId, Res.string.settings__link_respondfailed) { api.dismiss(requestId) }

    fun cancel(requestId: Long) = respond(requestId, Res.string.settings__link_removefailed) { api.dismiss(requestId) }

    /** One answer per request at a time: a double tap sent a second POST that 404'd and toasted an error. */
    private fun respond(requestId: Long, fallback: StringResource, block: suspend () -> Unit) {
        if (requestId in _state.value.busyRequests) return
        _state.update { it.copy(busyRequests = it.busyRequests + requestId) }
        viewModelScope.launch {
            try {
                guarded(fallback, block)
                refresh()
            } finally {
                _state.update { it.copy(busyRequests = it.busyRequests - requestId) }
            }
        }
    }

    /**
     * Turns one category of what I share with [userId] on or off. Optimistic,
     * reverted on failure; the PATCH carries only that category, so a stale
     * screen never re-shares something revoked elsewhere meanwhile.
     */
    fun toggleShare(userId: Long, cat: ShareCategory, on: Boolean) {
        val before = _state.value.links.data.firstOrNull { it.userId == userId } ?: return
        replaceLink(before.copy(sharesToThem = cat.set(before.sharesToThem, on)))
        viewModelScope.launch {
            try {
                val saved = api.update(userId, LinkPatch(sharesToThem = Optional.Value(cat.patch(on))))
                if (saved.userId == userId) replaceLink(saved)
            } catch (e: IOException) {
                replaceLink(before)
                _notices.tryEmit(Notice(serverText(e), Res.string.settings__link_share_updatefailed))
            }
        }
    }

    fun startEdit(link: Link) = _state.update { it.copy(editing = link.userId, labelDraft = link.label.orEmpty()) }

    fun setLabelDraft(v: String) = _state.update { it.copy(labelDraft = v) }

    /** Saves the inline label (blank clears it, so the email shows again). */
    fun saveLabel() {
        val s = _state.value
        val id = s.editing ?: return
        val current = s.links.data.firstOrNull { it.userId == id }
        val draft = s.labelDraft.trim()
        _state.update { it.copy(editing = null) }
        if (current == null || draft == current.label.orEmpty()) return
        replaceLink(current.copy(label = draft.ifEmpty { null }))
        act(Res.string.settings__link_labelupdatefailed) {
            api.update(id, LinkPatch(label = Optional.Value(draft.ifEmpty { null })))
        }
    }

    fun askUnlink(link: Link) = _state.update { it.copy(confirmUnlink = link) }

    fun dismissUnlink() = _state.update { if (it.unlinking) it else it.copy(confirmUnlink = null) }

    fun confirmUnlink() {
        val link = _state.value.confirmUnlink ?: return
        if (_state.value.unlinking) return
        _state.update { it.copy(unlinking = true) }
        viewModelScope.launch {
            guarded(Res.string.settings__link_removefailed) { api.remove(link.userId) }
            _state.update { it.copy(unlinking = false, confirmUnlink = null) }
            refresh()
        }
    }

    private fun replaceLink(l: Link) = _state.update { s ->
        s.copy(links = s.links.copy(data = s.links.data.map { if (it.userId == l.userId) l else it }))
    }

    private fun act(fallback: StringResource, block: suspend () -> Unit) {
        viewModelScope.launch {
            guarded(fallback, block)
            refresh()
        }
    }

    private suspend fun guarded(fallback: StringResource, block: suspend () -> Unit): Boolean = try {
        block()
        true
    } catch (e: IOException) {
        _notices.tryEmit(Notice(serverText(e), fallback))
        false
    }

    private fun serverText(e: IOException): String? = (e as? ApiException)?.message?.takeIf { it.isNotBlank() }
}
