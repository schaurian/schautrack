package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeMark
import kotlin.time.TimeSource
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
    private val clock: TimeSource = TimeSource.Monotonic,
    /** Delivers a [ServerEvent.Resync] that did not fit the buffer; cancelled by [close]. */
    private val overflow: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
) : ViewModelStoreOwner {
    override val viewModelStore = ViewModelStore()

    /**
     * Live events (Decided question 16) for the whole session. It outlives an
     * activity recreation (language, night mode, rotation), so a retained
     * screen ViewModel that subscribed once keeps receiving after it.
     */
    val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 64)

    private var expiredHandler: () -> Unit = {}

    /** The current shell's re-auth start; the shell sets it on every composition. */
    fun setSessionExpiredHandler(handler: () -> Unit) {
        expiredHandler = handler
    }

    /**
     * What screens get as `onSessionExpired`. Session ViewModels keep the lambda they were
     * made with, and they outlive an activity recreation (language, dark mode, font size);
     * a lambda of the old composition then wrote to dead state and re-auth never showed.
     * This one is stable and always calls the current shell's handler.
     */
    val onSessionExpired: () -> Unit = { expiredHandler() }

    /** Whether the shell has started once in this session (screens load from their init then). */
    private var started = false

    /** Whether the stream has connected once in this session. */
    private var connectedBefore = false

    /** When the last resync ran; a `ready` right after one adds nothing. */
    private var lastResync: TimeMark? = null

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
     * `ready` on each connection. Every connection but the session's first
     * follows a gap (background, a pause without a stop, a dropped stream, or a
     * resume while offline whose [onForeground] refetch failed), so it resyncs
     * too, unless a resync ran in the last [RESYNC_COALESCE]: a plain resume
     * then fetches once, not twice (the token's rate limit is 60 a minute).
     */
    suspend fun relay(stream: Flow<ServerEvent>, refreshMe: () -> Unit) {
        stream.collect { e ->
            if (e.name == "ready") {
                val recent = lastResync?.let { it.elapsedNow() < RESYNC_COALESCE } == true
                if (connectedBefore && !recent) resync(refreshMe)
                connectedBefore = true
            }
            events.emit(e)
        }
    }

    /**
     * Refetches `me` and tells every screen to reload. The Resync must arrive: it stands for
     * every event the closed stream missed, so a dropped one leaves screens stale until the
     * next resume. When a slow collector has filled the buffer, it waits for room instead.
     */
    private fun resync(refreshMe: () -> Unit) {
        lastResync = clock.markNow()
        refreshMe()
        if (!events.tryEmit(ServerEvent.Resync)) overflow.launch { events.emit(ServerEvent.Resync) }
    }

    fun close() {
        overflow.cancel()
        viewModelStore.clear()
    }

    companion object {
        val RESYNC_COALESCE = 5.seconds
    }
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
