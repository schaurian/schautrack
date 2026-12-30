package to.schauer.schautrack.ui.today

import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.isAfter
import to.schauer.schautrack.data.minusDays
import to.schauer.schautrack.data.plusDays
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.Days
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryPatch
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.MeUser
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.Status
import kotlinx.io.IOException
import kotlinx.datetime.LocalDate

/** One person's strip in the timeline: [userId] null is yourself. */
data class TimelineRow(val userId: Long?, val days: List<DayStat>, val goal: Int?, val threshold: Int)

/** A deleted entry that Undo can bring back with [key] (fresh per deletion). */
data class PendingUndo(val entry: Entry, val key: String)

/** One-off notices the screen turns into toasts. */
enum class TodayNotice {
    EntryDeleted, DeleteFailed, RestoreFailed, UpdateFailed, WeightSaved, WeightSaveFailed,
    BodyFatCleared, BodyFatInvalid, WeightDeleted, WeightDeleteFailed,
}

data class TodayState(
    val me: Me,
    /** The server's today (`me.server.today`), never the device clock. */
    val today: LocalDate,
    val selected: LocalDate,
    /** The linked account being viewed; null = your own day. */
    val viewUserId: Long? = null,
    val links: List<Link> = emptyList(),
    val entries: List<Entry> = emptyList(),
    val entriesLoaded: Boolean = false,
    /** The selected day's entries came back at least once; a later failed refresh then keeps the day on screen. */
    val dayShown: Boolean = false,
    val weight: Weight? = null,
    val lastWeight: Weight? = null,
    /** Bumped when the plan card's numbers may have changed (a resync, an own entry or weight change): it refetches. */
    val planVersion: Int = 0,
    /** The Timeline's week: 0 = this week, -1 = last week, … (web weekOffset). */
    val weekOffset: Int = 0,
    /** Column 0 of the week (the device region's first weekday, set by the Timeline). */
    val firstDay: DayOfWeek = DayOfWeek.MONDAY,
    val timeline: List<TimelineRow> = emptyList(),
    /** The first day of the week [timeline] holds; null before it loaded. */
    val timelineWeek: LocalDate? = null,
    val loaded: Boolean = false,
    /** Pull to refresh is running. */
    val refreshing: Boolean = false,
    val error: String? = null,
    val pendingUndo: PendingUndo? = null,
    val savingWeight: Boolean = false,
    val tourDismissed: Boolean = false,
    val notice: TodayNotice? = null,
    val noticeSeq: Int = 0,
) {
    val canEdit: Boolean get() = viewUserId == null
    val viewedLink: Link? get() = viewUserId?.let { id -> links.firstOrNull { it.userId == id } }

    /** Own day: everything. A linked day: only what they share with you. */
    val showsNutrition: Boolean get() = canEdit || viewedLink?.sharesWithMe?.nutrition == true
    val showsWeight: Boolean get() = canEdit || viewedLink?.sharesWithMe?.weight == true
    val showsTodos: Boolean get() = canEdit || viewedLink?.sharesWithMe?.todos == true
    val showsNotes: Boolean get() = canEdit || viewedLink?.sharesWithMe?.notes == true

    val isToday: Boolean get() = selected == today
    val caloriesEnabled: Boolean get() = me.user.enabled.calories
    val enabledMacros: List<Metric> get() = Metric.macros.filter { me.user.enabled[it] }

    /**
     * The web's `sharedMacros`: your own macros are always shown; in a linked
     * account's view only the macros that account tracks, the rest "Not shared".
     */
    fun macroShared(m: Metric): Boolean = canEdit || viewedLink?.macrosEnabled?.get(m.key) == true

    /** The macros an entry row lists: the ones you track, or the ones the viewed account shares. */
    fun entryMacroShown(m: Metric): Boolean = if (canEdit) me.user.enabled[m] else macroShared(m)
    val totalCalories: Int get() = entries.sumOf { it.calories }

    fun macroTotal(m: Metric): Int = entries.sumOf {
        when (m) {
            Metric.Calories -> it.calories
            Metric.Protein -> it.macros.protein ?: 0
            Metric.Carbs -> it.macros.carbs ?: 0
            Metric.Fat -> it.macros.fat ?: 0
            Metric.Fiber -> it.macros.fiber ?: 0
            Metric.Sugar -> it.macros.sugar ?: 0
        }
    }

    private val viewedRow: TimelineRow? get() = timeline.firstOrNull { it.userId == viewUserId }

    /** Own goal from /me; a linked account's from their /days row (null until it loaded). */
    val calorieGoal: Int?
        get() = if (canEdit) me.user.goals.calories ?: me.user.dailyGoal else viewedRow?.goal

    /** Macro goals are yours only: a linked account's are not in any response, so none are shown. */
    fun macroGoal(m: Metric): Int? = if (canEdit) me.user.goals[m] else null

    val calorieStatus: Status
        get() = if (canEdit) {
            macroStatus(totalCalories, calorieGoal, me.user.goalModes.calories, me.user.goalThreshold, dayOver)
        } else {
            val stat = viewedRow?.days?.firstOrNull { it.date == selected.toString() }
            if (stat != null && stat.reason?.metric == Metric.Calories.key) dayStatusToStatus(DotStatus.parse(stat.status))
            else macroStatus(totalCalories, calorieGoal, viewedCalorieMode, viewedRow?.threshold ?: 0, dayOver)
        }

    /**
     * A linked account's calorie goal mode: the one its /days rows carry (every row carries the
     * same), else the default. A fixed "limit" judged a friend's calorie target as a limit.
     */
    private val viewedCalorieMode: String
        get() = viewedRow?.days?.firstNotNullOfOrNull { d -> d.goals.firstOrNull { it.metric == Metric.Calories.key }?.mode }
            ?: MeUser.DEFAULT_MODES.calories

    /** Today is still running: its goals are judged only once their outcome is settled (design review r1 #7). */
    val dayOver: Boolean get() = selected < today

    fun macroStatusOf(m: Metric): Status =
        if (canEdit) macroStatus(macroTotal(m), macroGoal(m), me.user.goalModes[m], me.user.goalThreshold, dayOver) else Status.None
}

/**
 * Today (L1): the selected day of yourself or a linked account, the timeline,
 * the weight row, Undo for deleted entries, live updates and the first-run tour.
 *
 * [clock] is used only to wait for the user's midnight; which day is "today"
 * always comes from the server. [newKey] makes Idempotency-Keys. [initialDay] is
 * the day shown before the process was killed (never later than today).
 */
class TodayViewModel(
    private val apis: Apis,
    me: Me,
    private val clock: kotlin.time.Clock = kotlin.time.Clock.System,
    private val newKey: () -> String = { kotlin.uuid.Uuid.random().toString() },
    private val rollover: Boolean = true,
    initialDay: LocalDate? = null,
) : ViewModel() {
    private val serverToday = LocalDate.parse(me.server.today)
    private val _state = MutableStateFlow(
        (initialDay?.takeIf { !it.isAfter(serverToday) } ?: serverToday).let { day ->
            TodayState(me = me, today = serverToday, selected = day, weekOffset = weekOffsetOf(day, serverToday, DayOfWeek.MONDAY))
        },
    )
    val state: StateFlow<TodayState> = _state.asStateFlow()

    /** Called with a fresh `/me` (settings changed elsewhere, onboarding finished, day rolled over). */
    var onMeChanged: (Me) -> Unit = {}

    private var dayJob: Job? = null
    private var timelineJob: Job? = null
    private var debounceJob: Job? = null
    private var eventsJob: Job? = null

    init {
        load()
        if (rollover) viewModelScope.launch { rolloverLoop() }
    }

    fun load() {
        viewModelScope.launch {
            _state.update { it.copy(error = null) }
            try {
                val links = apis.links.links().data
                _state.update { it.copy(links = links) }
            } catch (e: IOException) {
                // Links only add the view switcher; your own day still loads.
            }
            refreshDay()
            refreshTimeline()
            _state.update { it.copy(loaded = true) }
        }
    }

    /**
     * Pull to refresh: `/me` (goals, enabled macros, today's date), the links,
     * the day and the timeline; [TodayState.refreshing] until all have answered.
     */
    fun refresh() {
        if (_state.value.refreshing) return
        _state.update { it.copy(refreshing = true) }
        viewModelScope.launch {
            try {
                val me = apis.me.me()
                setMe(me)
                onMeChanged(me)
            } catch (_: IOException) {
                // The day still reloads with the goals already on screen.
            }
            reload()
            _state.update { it.copy(refreshing = false) }
        }
    }

    /** Today was shown again (tab switch, back from a route): refetch a day already on screen; the first load runs from init. */
    fun refreshIfLoaded() {
        if (_state.value.loaded) viewModelScope.launch { reload() }
    }

    private fun planChanged() = _state.update { it.copy(planVersion = it.planVersion + 1) }

    /** Links, the shown day and the timeline, without clearing what is on screen. `/me` is the caller's. */
    private suspend fun reload() {
        planChanged()
        try {
            val links = apis.links.links().data
            _state.update { st ->
                st.copy(links = links, viewUserId = st.viewUserId?.takeIf { id -> links.any { it.userId == id } })
            }
        } catch (_: IOException) {
        }
        refreshDay()
        refreshTimeline()
        dayJob?.join()
        timelineJob?.join()
    }

    /** Follows the shell's latest `/me` (a settings change, a goal applied on Plan). */
    fun setMe(me: Me) {
        val s = _state.value
        if (s.me == me) return
        val newToday = LocalDate.parse(me.server.today)
        val follow = s.selected == s.today && newToday != s.today
        _state.update {
            val moved = it.copy(
                me = me, today = newToday, selected = if (follow) newToday else it.selected,
                weekOffset = if (follow) 0 else weekOffsetOf(it.selected, newToday, it.firstDay),
            )
            // Past midnight yesterday's entries must not show under the new day while it loads
            // (or for good, if that load fails): the day starts empty, as a picked day does.
            if (follow) moved.copy(entries = emptyList(), entriesLoaded = false, dayShown = false, weight = null, lastWeight = null, error = null) else moved
        }
        if (follow) {
            refreshDay()
            refreshTimeline()
        }
    }

    /** Collects the shell's live events until the ViewModel is cleared. */
    fun watch(events: Flow<ServerEvent>) {
        if (watching === events) return
        eventsJob?.cancel()
        watching = events
        eventsJob = viewModelScope.launch { events.collect { onEvent(it) } }
    }
    private var watching: Flow<ServerEvent>? = null

    fun onEvent(e: ServerEvent) {
        val s = _state.value
        when {
            // Back in the foreground: the shell refetched `/me`; the day may have changed too.
            e.isResync -> viewModelScope.launch { reload() }
            e.name in DAY_EVENTS -> {
                val viewed = s.viewUserId ?: s.me.user.id
                val source = e.sourceUserId ?: s.me.user.id
                if (source == s.me.user.id) planChanged()
                if (source != viewed) return
                debounceJob?.cancel()
                debounceJob = viewModelScope.launch {
                    delay(DEBOUNCE_MS)
                    refreshDay()
                    refreshTimeline()
                }
            }
            e.name.startsWith("link-") -> viewModelScope.launch {
                try {
                    val links = apis.links.links().data
                    _state.update { st ->
                        st.copy(links = links, viewUserId = st.viewUserId?.takeIf { id -> links.any { it.userId == id } })
                    }
                    refreshTimeline()
                } catch (_: IOException) {
                }
            }
            e.name == "settings-change" && (e.sourceUserId == null || e.sourceUserId == s.me.user.id) -> refreshMe()
        }
    }

    private fun refreshMe() {
        viewModelScope.launch { fetchMe() }
    }

    private suspend fun fetchMe() {
        try {
            val me = apis.me.me()
            setMe(me)
            onMeChanged(me)
        } catch (_: IOException) {
        }
    }

    private suspend fun rolloverLoop() {
        while (true) {
            val zone = runCatching { kotlinx.datetime.TimeZone.of(_state.value.me.user.timezone) }.getOrDefault(kotlinx.datetime.TimeZone.UTC)
            delay(untilNextMidnight(clock.now(), zone).inWholeMilliseconds)
            rollOver()
        }
    }

    /**
     * Midnight on the device: refetch `/me` until the server's day has moved too. A device
     * clock a few seconds ahead got yesterday back, and the next check was a day away.
     */
    suspend fun rollOver() {
        val before = _state.value.today
        for (i in 0 until ROLLOVER_TRIES) {
            if (i > 0) delay(ROLLOVER_RETRY_MS)
            fetchMe()
            if (_state.value.today != before) return
        }
    }

    /**
     * Today for the person on [userId]'s row: yours is the server's, a linked person's is
     * the date in their own timezone (the web's `view.todayStr`), so their running day is
     * not counted as settled in the week summary.
     */
    fun todayOf(userId: Long?): LocalDate {
        val s = _state.value
        if (userId == null) return s.today
        val tz = s.links.firstOrNull { it.userId == userId }?.timezone ?: return s.today
        return runCatching { clock.now().toLocalDateTime(TimeZone.of(tz)).date }.getOrDefault(s.today)
    }

    // --- day and view -------------------------------------------------------

    fun selectDay(d: LocalDate) {
        val s = _state.value
        val day = if (d.isAfter(s.today)) s.today else d
        if (day == s.selected) return
        // The old day's rows must never show under the new date, even when its load fails.
        _state.update { it.copy(selected = day, entries = emptyList(), entriesLoaded = false, dayShown = false, weight = null, lastWeight = null, error = null) }
        refreshDay()
        // The Timeline follows the selected day to its week (web Dashboard).
        val offset = weekOffsetOf(day, s.today, s.firstDay)
        if (offset != s.weekOffset) {
            _state.update { it.copy(weekOffset = offset) }
            refreshTimeline()
        }
    }

    /** The error state's Retry: shows the spinner until the day has loaded again. */
    fun retryDay() {
        _state.update { it.copy(entriesLoaded = false) }
        refreshDay()
    }

    fun previousDay() = selectDay(_state.value.selected.minusDays(1))
    fun nextDay() = selectDay(_state.value.selected.plusDays(1))
    fun backToToday() = selectDay(_state.value.today)

    /** Switches whose day is shown; null = yourself. An unknown id falls back to yourself. */
    fun selectUser(userId: Long?) {
        val s = _state.value
        val id = userId?.takeIf { it != s.me.user.id && s.links.any { l -> l.userId == it } }
        if (id == s.viewUserId) return
        _state.update { it.copy(viewUserId = id, entries = emptyList(), entriesLoaded = false, dayShown = false, weight = null, lastWeight = null) }
        refreshDay()
    }

    /** A timeline dot: that person's [date]. */
    fun pick(userId: Long?, date: LocalDate) {
        selectUser(userId)
        selectDay(date)
    }

    fun refreshDay() {
        dayJob?.cancel()
        dayJob = viewModelScope.launch {
            val s = _state.value
            val user = s.viewUserId
            val day = s.selected
            var failure: String? = null
            val entries = if (s.showsNutrition) {
                try {
                    apis.entries.list(day, user)
                } catch (e: IOException) {
                    failure = e.message ?: e::class.simpleName.orEmpty()
                    null
                }
            } else emptyList()
            val weights = if (s.showsWeight) {
                try {
                    // The day's reading and the one before it, however old the day is (the newest
                    // 120 missed a day older than that, and saving there overwrote the hidden reading).
                    apis.weight.list(user, limit = 2, to = day)
                } catch (_: IOException) {
                    null
                }
            } else emptyList()
            val cur = _state.value
            if (cur.viewUserId != user || cur.selected != day) return@launch
            val key = day.toString()
            _state.update {
                it.copy(
                    entries = (entries ?: it.entries).inLoggedOrder(),
                    entriesLoaded = true,
                    dayShown = it.dayShown || entries != null,
                    error = if (entries != null) null else failure,
                    weight = weights?.firstOrNull { w -> w.date == key } ?: if (weights != null) null else it.weight,
                    lastWeight = weights?.filter { w -> w.date < key }?.maxByOrNull { w -> w.date }
                        ?: if (weights != null) null else it.lastWeight,
                )
            }
        }
    }

    // --- timeline -----------------------------------------------------------

    /** ‹ / ›: the week [offset] weeks from this one, within a year back and never past this week. */
    fun showWeek(offset: Int) {
        val o = offset.coerceIn(-MAX_WEEKS_BACK, 0)
        if (o == _state.value.weekOffset) return
        _state.update { it.copy(weekOffset = o) }
        refreshTimeline()
    }

    /** The resolved first weekday (account pick, else locale); the shown week keeps the selected day. */
    fun setFirstDay(first: DayOfWeek) {
        val s = _state.value
        if (first == s.firstDay) return
        _state.update { it.copy(firstDay = first, weekOffset = weekOffsetOf(it.selected, it.today, first)) }
        refreshTimeline()
    }

    fun refreshTimeline() {
        timelineJob?.cancel()
        timelineJob = viewModelScope.launch {
            val s = _state.value
            val week = weekDates(s.today, s.firstDay, s.weekOffset)
            val from = week.first()
            // Nothing exists past today: a running week is asked for up to today.
            val to = if (week.last() > s.today) s.today else week.last()
            // Only people who share nutrition have dots to show; asking for the others would be a 403.
            val users = listOf<Long?>(null) + s.links.filter { it.sharesWithMe.nutrition }.map { it.userId }
            val rows = users.map { u ->
                async {
                    try {
                        val d: Days = apis.days.days(from, to, u)
                        TimelineRow(u, d.data, d.goal, d.threshold)
                    } catch (_: IOException) {
                        null
                    }
                }
            }.awaitAll().filterNotNull()
            _state.update { it.copy(timeline = rows, timelineWeek = from) }
        }
    }

    // --- entries ------------------------------------------------------------

    /** Deletes [e] at once (no confirm, as on the web) and offers Undo. */
    fun deleteEntry(e: Entry) {
        if (!_state.value.canEdit) return
        val index = _state.value.entries.indexOfFirst { it.id == e.id }
        _state.update { it.copy(entries = it.entries.filterNot { x -> x.id == e.id }) }
        viewModelScope.launch {
            try {
                apis.entries.delete(e.id)
                // A fresh key per deletion: a retried Undo replays only itself, never an older create.
                _state.update { it.copy(pendingUndo = PendingUndo(e, newKey())) }
                notice(TodayNotice.EntryDeleted)
                refreshTimeline()
            } catch (_: IOException) {
                // Still on the server: put the row back where it was, then reload (which may fail too).
                _state.update { st ->
                    if (st.selected.toString() != e.date || st.entries.any { it.id == e.id }) st
                    else st.copy(entries = st.entries.toMutableList().apply { add(index.coerceIn(0, size), e) })
                }
                notice(TodayNotice.DeleteFailed)
                refreshDay()
            }
        }
    }

    /** Re-creates the last deleted entry with the same day, name, calories and macros. */
    fun undoDelete() {
        val u = _state.value.pendingUndo ?: return
        viewModelScope.launch {
            try {
                val body = restoreBody(u.entry)
                try {
                    apis.entries.create(body, u.key)
                } catch (x: ApiException) {
                    // The 400 released the key, so the retry may reuse it.
                    if (!refusedRestoreField(x)) throw x
                    apis.entries.create(body.copy(restore = Optional.Absent), u.key)
                }
                _state.update { it.copy(pendingUndo = null) }
                refreshDay()
                refreshTimeline()
            } catch (_: IOException) {
                notice(TodayNotice.RestoreFailed)
            }
        }
    }

    /** Saves the edit sheet: only fields that changed are sent. */
    fun updateEntry(e: Entry, name: String, calories: Int?, macros: Map<Metric, Int?>) {
        if (!_state.value.canEdit) return
        val trimmed = name.trim()
        fun <T> changed(old: T?, new: T?): Optional<T> = if (old == new) Optional.Absent else Optional.Value(new)
        val patch = EntryPatch(
            name = if (trimmed == (e.name ?: "")) Optional.Absent else Optional.Value(trimmed.ifEmpty { null }),
            calories = if (calories == null) Optional.Absent else changed(e.calories, calories),
            protein = if (Metric.Protein in macros) changed(e.macros.protein, macros[Metric.Protein]) else Optional.Absent,
            carbs = if (Metric.Carbs in macros) changed(e.macros.carbs, macros[Metric.Carbs]) else Optional.Absent,
            fat = if (Metric.Fat in macros) changed(e.macros.fat, macros[Metric.Fat]) else Optional.Absent,
            fiber = if (Metric.Fiber in macros) changed(e.macros.fiber, macros[Metric.Fiber]) else Optional.Absent,
            sugar = if (Metric.Sugar in macros) changed(e.macros.sugar, macros[Metric.Sugar]) else Optional.Absent,
        )
        if (patch == EntryPatch()) return
        viewModelScope.launch {
            try {
                val updated = apis.entries.update(e.id, patch)
                _state.update { it.copy(entries = it.entries.map { x -> if (x.id == e.id) updated else x }.inLoggedOrder()) }
                refreshDay()
                refreshTimeline()
            } catch (_: IOException) {
                notice(TodayNotice.UpdateFailed)
                refreshDay()
            }
        }
    }

    // --- weight -------------------------------------------------------------

    /**
     * Saves the weight sheet. Body fat is three-state ([bodyFatEdit]): untouched
     * sends no key, blanked sends null, a number sets it. Returns false when the
     * input was not accepted (the sheet stays open).
     */
    fun saveWeight(weightText: String, bodyFatText: String, onDone: (Boolean) -> Unit = {}) {
        val s = _state.value
        if (!s.canEdit) return onDone(false)
        // The sheet shows one decimal; an untouched field keeps the stored value (80.25 stays
        // 80.25 when only body fat is added), as the web leaves weight alone then.
        val stored = s.weight?.weight
        val w = if (stored != null && weightText.trim() == formatDecimal(stored)) stored else parseDecimal(weightText)
        if (w == null || w <= 0.0) return onDone(false)
        val bf = if (s.me.features.bodyFat) bodyFatEdit(s.weight?.bodyFat, bodyFatText) else BodyFatEdit.Leave
        if (bf == BodyFatEdit.Invalid) {
            notice(TodayNotice.BodyFatInvalid)
            return onDone(false)
        }
        _state.update { it.copy(savingWeight = true) }
        viewModelScope.launch {
            try {
                val saved = apis.weight.put(s.selected, w, bf.toOptional())
                _state.update { it.copy(weight = saved, savingWeight = false) }
                planChanged()
                notice(if (bf == BodyFatEdit.Clear) TodayNotice.BodyFatCleared else TodayNotice.WeightSaved)
                onDone(true)
            } catch (_: IOException) {
                _state.update { it.copy(savingWeight = false) }
                notice(TodayNotice.WeightSaveFailed)
                onDone(false)
            }
        }
    }

    fun deleteWeight(onDone: () -> Unit = {}) {
        val s = _state.value
        if (!s.canEdit || s.weight == null) return
        viewModelScope.launch {
            try {
                apis.weight.delete(s.selected)
                _state.update { it.copy(weight = null) }
                planChanged()
                notice(TodayNotice.WeightDeleted)
                refreshDay()
            } catch (_: IOException) {
                notice(TodayNotice.WeightDeleteFailed)
            }
            onDone()
        }
    }

    // --- tour ---------------------------------------------------------------

    /** Closes the tour and records it as seen (fire-and-forget, as on the web). */
    fun finishTour() {
        _state.update { it.copy(tourDismissed = true) }
        if (_state.value.me.user.onboardingCompleted) return
        viewModelScope.launch {
            try {
                val me = apis.me.patch(MePatch(onboardingCompleted = Optional.Value(true)))
                setMe(me)
                onMeChanged(me)
            } catch (_: IOException) {
                // The tour offers itself again next time, which beats blocking Today.
            }
        }
    }

    private fun notice(n: TodayNotice) {
        _state.update { it.copy(notice = n, noticeSeq = it.noticeSeq + 1) }
    }

    fun noticeShown() {
        _state.update { it.copy(notice = null) }
    }

    companion object {
        /** Events that change a day's entries, weight, todos or note. */
        val DAY_EVENTS = setOf("entry-change", "todo-change", "note-change")
        const val DEBOUNCE_MS = 300L

        /** `/me` fetches at midnight until the server's day has moved, [ROLLOVER_RETRY_MS] apart. */
        const val ROLLOVER_TRIES = 5
        const val ROLLOVER_RETRY_MS = 30_000L
    }
}

/**
 * The full-page error: the day failed and there is nothing of it to show (the web's
 * `isError && !dashboard`). A failed refresh of a day already shown, even an empty one,
 * keeps its rings and goals and only toasts.
 */
val TodayState.showsDayError: Boolean get() = error != null && entries.isEmpty() && !dayShown
