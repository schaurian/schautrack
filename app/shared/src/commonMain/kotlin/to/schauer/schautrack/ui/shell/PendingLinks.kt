package to.schauer.schautrack.ui.shell

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.LinksApi
import to.schauer.schautrack.data.model.ServerEvent

/**
 * The count behind the dot on the Settings tab: incoming link requests,
 * refetched on start and on every `link-*` event (the payload is never
 * trusted, Decided question 16).
 */
class PendingLinks(private val links: LinksApi) {
    private val _incoming = MutableStateFlow(0)
    val incoming: StateFlow<Int> = _incoming.asStateFlow()

    /**
     * The email of each request that arrived while the app was open (the web's
     * "%s wants to link with you" toast). Taken from the refetched list, not
     * from the event's payload; requests already there at start are not new.
     */
    private val _arrivals = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val arrivals: SharedFlow<String> = _arrivals.asSharedFlow()

    private var seen: Set<Long>? = null

    suspend fun refresh() {
        try {
            val incoming = links.links().pending.incoming
            _incoming.value = incoming.size
            val before = seen
            if (before != null) incoming.filter { it.id !in before }.forEach { _arrivals.tryEmit(it.email) }
            seen = incoming.map { it.id }.toSet()
        } catch (_: ApiException) {
            // Keep the last known count; the next event retries.
        }
    }

    /** Refreshes now, then on each link event from [events], until [scope] ends. */
    fun watch(scope: CoroutineScope, events: Flow<ServerEvent>): Job = scope.launch {
        refresh()
        events.collect { if (it.name.startsWith("link-") || it.isResync) refresh() }
    }
}
