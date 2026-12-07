package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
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

    internal fun close() = viewModelStore.clear()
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
