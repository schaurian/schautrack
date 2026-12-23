package to.schauer.schautrack.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.resources.Res
import to.schauer.schautrack.resources.auth__deleteaccount_accountdeletedsuccess
import to.schauer.schautrack.resources.session_ended
import to.schauer.schautrack.resources.signout_token_not_revoked
import org.jetbrains.compose.resources.StringResource
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.MIN_SERVER_VERSION
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.shell.VersionCheck
import to.schauer.schautrack.ui.shell.checkServerVersion
import to.schauer.schautrack.ui.shell.missingScopes

/** What the signed-in shell may show, decided after `GET /me` loads. */
sealed interface Gate {
    data object Loading : Gate
    data class Failed(val message: String?) : Gate

    /** Decided question 20: the server predates the parity API. */
    data class ServerTooOld(val found: String, val needed: String) : Gate

    /** Decided question 9: the token lacks [missing]; sign in once more to get them. */
    data class RescopeRequired(val missing: List<String>) : Gate
    data object Ready : Gate
}

data class HomeState(
    val me: Me? = null,
    val gate: Gate = Gate.Loading,
    val signingOut: Boolean = false,
    /** The notice the sign-in screen shows after this sign-out (a string resource, so it follows the app language). */
    val signOutNote: StringResource? = null,
    val signedOut: Boolean = false,
)

/**
 * The signed-in shell's state: loads `GET /me` (today's date, goals and
 * features for every screen), runs the server-version check and then the
 * re-scope check, and signs out.
 */
class HomeViewModel(
    private val apis: Apis,
    private val store: SessionStore,
    private val minServerVersion: String = MIN_SERVER_VERSION,
    private val log: (String) -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(HomeState())
    val state: StateFlow<HomeState> = _state.asStateFlow()

    /** Set once the user chose "later" on the re-scope screen; not asked again in this session. */
    private var rescopeSkipped = false

    init {
        load()
    }

    fun load() {
        _state.update { it.copy(gate = Gate.Loading) }
        viewModelScope.launch {
            val me = try {
                apis.me.me()
            } catch (e: ApiException) {
                if (e.isUnauthorized) return@launch expired()
                _state.update { it.copy(gate = Gate.Failed(e.message)) }
                return@launch
            }
            store.lastScopes = me.token.scopes
            _state.update { it.copy(me = me) }
            val version = checkServerVersion(me.server.version, minServerVersion, log)
            if (version is VersionCheck.ServerTooOld) {
                _state.update { it.copy(gate = Gate.ServerTooOld(version.found, version.needed)) }
                return@launch
            }
            val missing = if (rescopeSkipped) emptyList() else missingScopes(me)
            _state.update { it.copy(gate = if (missing.isEmpty()) Gate.Ready else Gate.RescopeRequired(missing)) }
        }
    }

    /**
     * The token's missing scopes against the server's grantable catalogue
     * (`GET /api/tokens`, session surface). When the catalogue cannot be read
     * (session expired, older server) nothing is required: prompting without
     * knowing what to ask for could loop.
     */
    private suspend fun missingScopes(me: Me): List<String> {
        val catalogue = try {
            apis.account.tokens().scopes.map { it.scope }.toSet()
        } catch (e: ApiException) {
            log("Scope catalogue unavailable (${e.status}); skipping the re-scope check.")
            return emptyList()
        }
        if (catalogue.isEmpty()) return emptyList()
        return missingScopes(me.token.scopes, catalogue)
    }

    /** "Later" on the re-scope screen: use the app with the scopes it has. */
    fun skipRescope() {
        rescopeSkipped = true
        if (_state.value.gate is Gate.RescopeRequired) _state.update { it.copy(gate = Gate.Ready) }
    }

    /** A screen changed `me` (PATCH /me echo); every tab sees the new value. */
    fun setMe(me: Me) = _state.update { it.copy(me = me) }

    /** Refetches `me` without leaving the shell (after apply-budget, a language change …). */
    fun refreshMe() {
        viewModelScope.launch {
            try {
                val me = apis.me.me()
                _state.update { it.copy(me = me) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) expired()
            }
        }
    }

    /**
     * Revokes this device's token on the server (session surface), ends the
     * session, then clears the device. When the revoke fails the device is
     * still signed out, and the note says where to revoke the token.
     */
    fun signOut() {
        if (_state.value.signingOut) return
        val tokenId = _state.value.me?.token?.id ?: store.load()?.tokenId ?: 0L
        _state.update { it.copy(signingOut = true) }
        viewModelScope.launch {
            val revoked = tokenId > 0 && runCatching { apis.auth.revokeToken(tokenId) }.isSuccess
            runCatching { apis.account.logout() }
            store.clear()
            _state.update {
                it.copy(
                    signingOut = false,
                    signedOut = true,
                    signOutNote = if (revoked) null else Res.string.signout_token_not_revoked,
                )
            }
        }
    }

    /**
     * The account was deleted (its tokens went with it): drop the session and go back to
     * sign-in with [note], the web's "Account deleted" toast, not the session-ended notice.
     */
    fun accountDeleted() {
        store.clear()
        _state.update { it.copy(signedOut = true, signOutNote = Res.string.auth__deleteaccount_accountdeletedsuccess) }
    }

    /** The token stopped working (revoked or expired): drop it and go back to sign-in. */
    fun expired() {
        store.clear()
        _state.update { it.copy(signedOut = true, signOutNote = Res.string.session_ended) }
    }
}
