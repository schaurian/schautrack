package to.schauer.schautrack.ui.admin

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.AdminApi
import to.schauer.schautrack.data.http.SessionExpired
import to.schauer.schautrack.data.model.AdminSetting
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AdminUser
import to.schauer.schautrack.data.model.Invite

data class AdminState(
    val loading: Boolean = true,
    val loadError: String? = null,
    val sort: AdminSort = AdminSort.Created,
    val users: List<AdminUser> = emptyList(),
    val page: Int = 0,
    val hasMore: Boolean = false,
    val loadingMore: Boolean = false,
    val search: String = "",
    val deletingUser: Long? = null,
    val settings: Map<String, AdminSetting> = emptyMap(),
    val settingsOrder: List<String> = emptyList(),
    /** Edited values; null = unset ("Reset"). Only these keys are sent. */
    val drafts: Map<String, String?> = emptyMap(),
    val saving: Boolean = false,
    val saved: Boolean = false,
    val invites: List<Invite>? = null,
    val creatingInvite: Boolean = false,
    /** A failed action's server message (null text = the generic copy of [errorKind]). */
    val error: AdminError? = null,
) {
    /** Users matching the email search, among those loaded. */
    val visibleUsers: List<AdminUser>
        get() = if (search.isBlank()) users else users.filter { it.email.contains(search.trim(), ignoreCase = true) }

    /** Settings keys grouped by section in the canonical order. */
    val sections: List<Pair<String, List<String>>>
        get() {
            val bySection = settingsOrder.filter { it in settings }.groupBy { settings.getValue(it).section }
            return SECTION_ORDER.mapNotNull { s -> bySection[s]?.takeIf { it.isNotEmpty() }?.let { s to it } }
        }

    fun isEnv(key: String) = settings[key]?.source == "env"
    fun isDirty(key: String) = key in drafts

    /** What a field shows: its draft, else the stored value as text. */
    fun valueOf(key: String): String =
        if (key in drafts) drafts[key].orEmpty() else settings[key]?.value.let { v -> if (v is JsonPrimitive && v !is JsonNull) v.contentOrNull.orEmpty() else "" }

    companion object {
        val SECTION_ORDER = listOf("general", "ai", "oidc", "passkeys", "features", "smtp", "security", "legal", "seo")
        val BOOL_KEYS = setOf("enable_legal", "enable_barcode", "oidc_require_invite", "smtp_secure", "trust_proxy", "robots_index")
        const val REGISTRATION_KEY = "enable_registration"
    }
}

data class AdminError(val text: String?, val kind: Kind) {
    enum class Kind { DeleteUser, CreateInvite, DeleteInvite, SaveSettings }
}

/**
 * Administration (L7): users (server-sorted, 25 per page, email search over
 * the loaded pages, delete), invites (create, copy link, delete) and app
 * settings (typed fields, env-sourced keys read-only, Reset = unset, saved
 * on demand). Every call is the session surface's RequireAdmin.
 */
class AdminViewModel(
    private val admin: AdminApi,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {
    private val _state = MutableStateFlow(AdminState())
    val state: StateFlow<AdminState> = _state.asStateFlow()

    init {
        load()
        loadInvites()
    }

    private fun handle(e: ApiException) {
        if (e is SessionExpired) onSessionExpired()
    }

    fun load() {
        val sort = _state.value.sort
        _state.update { it.copy(loading = true, loadError = null) }
        viewModelScope.launch {
            try {
                val o = admin.overview(sort, 0)
                _state.update {
                    it.copy(
                        loading = false, users = o.users, page = 0, hasMore = o.users.size >= AdminApi.PAGE_SIZE,
                        settings = o.settings, settingsOrder = o.settingsOrder.ifEmpty { o.settings.keys.toList() },
                    )
                }
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(loading = false, loadError = e.message) }
            }
        }
    }

    fun setSort(sort: AdminSort) {
        if (sort == _state.value.sort) return
        _state.update { it.copy(sort = sort) }
        load()
    }

    fun setSearch(q: String) = _state.update { it.copy(search = q) }

    fun loadMore() {
        val s = _state.value
        if (!s.hasMore || s.loadingMore) return
        _state.update { it.copy(loadingMore = true) }
        viewModelScope.launch {
            try {
                val o = admin.overview(s.sort, s.page + 1)
                _state.update { st ->
                    val known = st.users.map { it.id }.toSet()
                    st.copy(
                        loadingMore = false, page = s.page + 1, hasMore = o.users.size >= AdminApi.PAGE_SIZE,
                        users = st.users + o.users.filterNot { it.id in known },
                    )
                }
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(loadingMore = false, hasMore = false) }
            }
        }
    }

    /** Deletes a user after the confirm dialog; [done] closes it on success only. */
    fun deleteUser(id: Long, done: () -> Unit = {}) {
        _state.update { it.copy(deletingUser = id, error = null) }
        viewModelScope.launch {
            try {
                admin.deleteUser(id)
                _state.update { st -> st.copy(deletingUser = null, users = st.users.filterNot { it.id == id }) }
                done()
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(deletingUser = null, error = AdminError(e.message, AdminError.Kind.DeleteUser)) }
            }
        }
    }

    // ---- invites ----

    fun loadInvites() {
        viewModelScope.launch {
            try {
                val list = admin.invites()
                _state.update { it.copy(invites = list) }
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(invites = it.invites ?: emptyList()) }
            }
        }
    }

    fun createInvite(email: String?, done: () -> Unit = {}) {
        _state.update { it.copy(creatingInvite = true, error = null) }
        viewModelScope.launch {
            try {
                admin.createInvite(email?.trim()?.takeIf { it.isNotEmpty() })
                _state.update { it.copy(creatingInvite = false) }
                done()
                loadInvites()
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(creatingInvite = false, error = AdminError(e.message, AdminError.Kind.CreateInvite)) }
            }
        }
    }

    fun deleteInvite(id: Long) {
        viewModelScope.launch {
            try {
                admin.deleteInvite(id)
                _state.update { st -> st.copy(invites = st.invites?.filterNot { it.id == id }) }
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(error = AdminError(e.message, AdminError.Kind.DeleteInvite)) }
            }
        }
    }

    // ---- settings ----

    /** Edits a field. An env-sourced key is read-only: the environment wins, so the edit is refused. */
    fun edit(key: String, value: String) {
        if (_state.value.isEnv(key)) return
        _state.update { it.copy(drafts = it.drafts + (key to value), saved = false) }
    }

    /** "Reset": unsets the key (sent as null → the wire's unset). Refused for env-sourced keys. */
    fun reset(key: String) {
        if (_state.value.isEnv(key)) return
        _state.update { it.copy(drafts = it.drafts + (key to null), saved = false) }
    }

    /** Drops a field's draft (a declined dangerous change). */
    fun discard(key: String) = _state.update { it.copy(drafts = it.drafts - key) }

    /** Dirty keys flagged dangerous: each needs its typed phrase before [save]. */
    fun dangerousDrafts(): List<String> = _state.value.let { s -> s.drafts.keys.filter { s.settings[it]?.dangerous == true && !s.isEnv(it) } }

    fun save() {
        val s = _state.value
        val values = s.drafts.filterKeys { !s.isEnv(it) }
        if (values.isEmpty() || s.saving) return
        _state.update { it.copy(saving = true, error = null, saved = false) }
        viewModelScope.launch {
            try {
                admin.saveSettings(values)
                _state.update { it.copy(saving = false, saved = true, drafts = it.drafts - values.keys) }
                load()
            } catch (e: ApiException) {
                handle(e)
                _state.update { it.copy(saving = false, error = AdminError(e.message, AdminError.Kind.SaveSettings)) }
            }
        }
    }
}
