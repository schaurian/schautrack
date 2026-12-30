package to.schauer.schautrack.ui.settings.sections

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.IOException
import org.jetbrains.compose.resources.StringResource
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.TodaySectionSetting
import to.schauer.schautrack.resources.*
import to.schauer.schautrack.ui.today.DEFAULT_TODAY_SECTIONS
import to.schauer.schautrack.ui.today.TodaySection
import to.schauer.schautrack.ui.today.resolveTodaySections

/** One row of Settings → Today page. */
data class TodaySectionRow(val section: TodaySection, val visible: Boolean)

/** What the screen announces after a move or reset (TalkBack reads the live region). */
sealed interface TodaySectionsNotice {
    data class Moved(val section: TodaySection, val position: Int, val total: Int) : TodaySectionsNotice
    data object Reset : TodaySectionsNotice
}

data class TodaySectionsState(
    val rows: List<TodaySectionRow>,
    /** False on a server older than the setting: the card is not shown (a PATCH would be refused). */
    val available: Boolean,
    val notice: TodaySectionsNotice? = null,
    val toast: StringResource? = null,
) {
    /** The default order, todos and notes as they are: Reset would change nothing. */
    val isDefault: Boolean
        get() = rows.map { it.section } == DEFAULT_TODAY_SECTIONS &&
            rows.all { it.visible || it.section == TodaySection.Todos || it.section == TodaySection.Notes }
}

private fun rowsOf(me: Me): List<TodaySectionRow> =
    resolveTodaySections(me.user.todaySections).map { (s, v) -> TodaySectionRow(s, v) }

/**
 * Settings → Today page, through `PATCH /me today_sections`. Every change shows at once and saves
 * in the background; saves go out one at a time and only the newest is sent (rapid moves coalesce).
 * The server's echo goes to [onMeChanged], so Today re-renders and the Todos / Daily notes switches
 * (the same columns) follow. A failed save puts the last saved list back with the web's toast.
 */
class TodaySectionsViewModel(
    private val api: MeApi,
    initial: Me,
    private val onMeChanged: (Me) -> Unit,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(TodaySectionsState(rowsOf(initial), initial.user.todaySections != null))
    val state: StateFlow<TodaySectionsState> = _state.asStateFlow()

    private val sending = Mutex()
    private var version = 0
    private var inFlight = 0
    private var saved: List<TodaySectionRow> = _state.value.rows

    /** A newer `/me` (another device, the Todos switch above) unless a save of ours is on its way. */
    fun sync(me: Me) {
        if (inFlight > 0) return
        saved = rowsOf(me)
        _state.update { it.copy(rows = saved, available = me.user.todaySections != null) }
    }

    fun move(index: Int, delta: Int) {
        val rows = _state.value.rows
        val to = index + delta
        if (index !in rows.indices || to !in rows.indices || delta == 0) return
        val next = rows.toMutableList().apply { add(to, removeAt(index)) }
        _state.update { it.copy(rows = next, notice = TodaySectionsNotice.Moved(rows[index].section, to + 1, rows.size)) }
        send(Optional.Value(next.map { TodaySectionSetting(it.section.id, it.visible) }))
    }

    fun setVisible(section: TodaySection, visible: Boolean) {
        if (section == TodaySection.Entries) return
        val next = _state.value.rows.map { if (it.section == section) it.copy(visible = visible) else it }
        if (next == _state.value.rows) return
        _state.update { it.copy(rows = next) }
        send(Optional.Value(next.map { TodaySectionSetting(it.section.id, it.visible) }))
    }

    fun reset() {
        val rows = _state.value.rows
        val flag = { s: TodaySection -> rows.firstOrNull { it.section == s }?.visible ?: true }
        val next = DEFAULT_TODAY_SECTIONS.map {
            TodaySectionRow(it, if (it == TodaySection.Todos || it == TodaySection.Notes) flag(it) else true)
        }
        _state.update { it.copy(rows = next, notice = TodaySectionsNotice.Reset) }
        send(Optional.Value(null))
    }

    private fun send(body: Optional<List<TodaySectionSetting>>) {
        val v = ++version
        inFlight++
        viewModelScope.launch {
            try {
                sending.withLock {
                    // A newer change is queued behind this one: it carries the whole list, so skip.
                    if (v != version) return@withLock
                    val echo = api.patch(MePatch(todaySections = body))
                    saved = rowsOf(echo)
                    if (v == version) _state.update { it.copy(rows = saved) }
                    onMeChanged(echo)
                }
            } catch (e: IOException) {
                if (v == version) _state.update { it.copy(rows = saved, toast = Res.string.settings__todaysections_savefailed) }
                if (e is ApiException && e.isUnauthorized) onSessionExpired()
            } finally {
                inFlight--
            }
        }
    }

    fun consumeToast() = _state.update { it.copy(toast = null) }
}
