package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.ServerEvent

/**
 * Everything one signed-in session owns: its [apis] (with that session's
 * bearer token), the flag its 401s raise, the live-event flow, and a
 * [ViewModelStore] that every screen ViewModel under the signed-in shell lives
 * in. A screen ViewModel therefore can never outlive its session or carry an
 * earlier session's token into the next one (another account on a shared
 * device, or the same account after a re-auth minted a new token).
 */
class SessionScope(
    val token: String,
    val apis: Apis,
    val tokenRejected: MutableStateFlow<Boolean> = MutableStateFlow(false),
) : ViewModelStoreOwner {
    override val viewModelStore = ViewModelStore()

    /**
     * Live events (Decided question 16) for the whole session. It outlives an
     * activity recreation (language, night mode, rotation), so a retained
     * screen ViewModel that subscribed once keeps receiving after it.
     */
    val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 64)

    /** Whether the shell has started once in this session (screens load from their init then). */
    private var started = false

    /**
     * The signed-in shell's ON_START. The stream runs only in the foreground,
     * so whatever changed elsewhere while the app was in the background (on the
     * web, by a linked account) arrived as events nobody heard. Every start but
     * the session's first therefore refetches `/me` ([refreshMe]: goals, enabled
     * macros, today's date) and tells every screen to reload ([ServerEvent.Resync]).
     */
    fun onForeground(refreshMe: () -> Unit) {
        if (!started) {
            started = true
            return
        }
        resync(refreshMe)
    }

    /**
     * Relays one foreground period's [stream] into [events]. The server sends
     * `ready` on each connection; the first follows [onForeground]'s resync, a
     * later one is a reconnect after a drop, whose gap is caught up the same way.
     */
    suspend fun relay(stream: Flow<ServerEvent>, refreshMe: () -> Unit) {
        var connected = false
        stream.collect { e ->
            if (e.name == "ready") {
                if (connected) resync(refreshMe)
                connected = true
            }
            events.emit(e)
        }
    }

    private fun resync(refreshMe: () -> Unit) {
        refreshMe()
        events.tryEmit(ServerEvent.Resync)
    }

    fun close() = viewModelStore.clear()
}

/**
 * Activity-retained holder of the current [SessionScope]: the same scope comes
 * back across configuration changes, and the previous one is cleared (its
 * ViewModels with it) as soon as the session ends or its token changes.
 */
class SessionScopes : ViewModel() {
    private var current: SessionScope? = null

    /** The scope for [token]: the current one if it is that session's, else a new one from [create] after clearing the old. */
    fun scopeFor(token: String, create: () -> SessionScope): SessionScope {
        current?.let {
            if (it.token == token) return it
            it.close()
        }
        return create().also { current = it }
    }

    /** Signed out: clears the session's ViewModels now, not at the next sign-in. */
    fun end() {
        current?.close()
        current = null
    }

    override fun onCleared() = end()
}
