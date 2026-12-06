package to.schauer.schautrack.ui.shell

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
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

    suspend fun refresh() {
        try {
            _incoming.value = links.links().pending.incoming.size
        } catch (_: ApiException) {
            // Keep the last known count; the next event retries.
        }
    }

    /** Refreshes now, then on each link event from [events], until [scope] ends. */
    fun watch(scope: CoroutineScope, events: Flow<ServerEvent>): Job = scope.launch {
        refresh()
        events.collect { if (it.name.startsWith("link-")) refresh() }
    }
}
