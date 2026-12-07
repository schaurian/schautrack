package to.schauer.schautrack.ui.plan

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.api.PlanApi
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.PlanMetrics
import to.schauer.schautrack.data.model.PlanMetricsView
import to.schauer.schautrack.data.model.WeightGoal
import java.math.BigDecimal
import java.time.LocalDate
import java.util.UUID

/** A number as the user would type it: 165.0 → "165", 74.8 → "74.8". */
fun plainNumber(v: Double): String = BigDecimal.valueOf(v).stripTrailingZeros().toPlainString()

/** "72,5" or "72.5" → 72.5; blank, zero, negative or garbage → null. */
fun parsePositive(s: String): Double? = s.trim().replace(',', '.').toDoubleOrNull()?.takeIf { it > 0 && it.isFinite() }

/** The goal sheet as typed. Weights are in the plan's unit and are sent as typed, never converted. */
data class GoalDraft(val target: String = "", val paceMode: String = "rate", val rate: String = "", val date: String = "") {
    /** The PUT /plan/goal body, or null while the draft is incomplete or malformed. */
    fun toInput(): PlanGoalInput? {
        val t = parsePositive(target) ?: return null
        return when (paceMode) {
            "rate" -> PlanGoalInput(t, "rate", ratePerWeek = Optional.Value(parsePositive(rate) ?: return null))
            "date" -> {
                val d = runCatching { LocalDate.parse(date.trim()) }.getOrNull() ?: return null
                PlanGoalInput(t, "date", targetDate = Optional.Value(d.toString()))
            }
            else -> null
        }
    }

    companion object {
        fun from(goal: WeightGoal?): GoalDraft = if (goal == null) GoalDraft() else GoalDraft(
            target = plainNumber(goal.targetWeight),
            paceMode = goal.paceMode.takeIf { it == "rate" || it == "date" } ?: "rate",
            rate = goal.ratePerWeek?.let(::plainNumber).orEmpty(),
            date = goal.targetDate.orEmpty(),
        )
    }
}

/** The metrics sheet as typed; blank = not given (PUT replaces all four, so blank clears). */
data class MetricsDraft(val height: String = "", val birthYear: String = "", val sex: String = "", val activity: String = "") {
    fun toInput(): PlanMetrics? {
        val h = height.trim().takeIf { it.isNotEmpty() }?.let { parsePositive(it) ?: return null }
        val y = birthYear.trim().takeIf { it.isNotEmpty() }?.let { it.toIntOrNull() ?: return null }
        return PlanMetrics(h, y, sex.ifEmpty { null }, activity.ifEmpty { null })
    }

    companion object {
        fun from(m: PlanMetricsView) = MetricsDraft(
            m.heightCm?.let(::plainNumber).orEmpty(), m.birthYear?.toString().orEmpty(), m.sex.orEmpty(), m.activityLevel.orEmpty(),
        )
    }
}

enum class PlanSheet { Goal, Metrics, History }

/** One-shot notices the screen shows as toasts. */
sealed interface PlanNotice {
    data object BudgetApplied : PlanNotice
    data class BudgetFailed(val message: String?) : PlanNotice
    data object MetricsCleared : PlanNotice
    data class MetricsClearFailed(val message: String?) : PlanNotice
    data class Failed(val message: String?) : PlanNotice
}

data class PlanState(
    val loading: Boolean = true,
    val plan: Plan? = null,
    val loadError: String? = null,
    val refreshing: Boolean = false,
    val sheet: PlanSheet? = null,
    val goalDraft: GoalDraft = GoalDraft(),
    val metricsDraft: MetricsDraft = MetricsDraft(),
    val sheetSaving: Boolean = false,
    /** The open sheet's error, ready to show (the web's copy where it has one). */
    val sheetError: String? = null,
    val applying: Boolean = false,
    val confirmAbandon: Boolean = false,
    val abandoning: Boolean = false,
    val clearing: Boolean = false,
) {
    val unit: String get() = plan?.unit ?: "kg"
    val needsSetup: Boolean get() = plan?.let { !it.metrics.complete || it.currentWeight == null || it.goal == null } ?: false
    val goalSavable: Boolean get() = goalDraft.toInput() != null
}

/**
 * The Plan tab: GET /plan, the goal and metrics sheets, apply-budget, abandon.
 * After apply-budget it refetches `me` and publishes it on [meUpdates] (the
 * shell's `me`, so Today's ring and Settings show the new goal).
 */
class PlanViewModel(
    private val api: PlanApi,
    private val meApi: MeApi,
    private val newKey: () -> String = { UUID.randomUUID().toString() },
) : ViewModel() {
    private val _state = MutableStateFlow(PlanState())
    val state: StateFlow<PlanState> = _state.asStateFlow()

    private val _meUpdates = MutableSharedFlow<Me>(extraBufferCapacity = 4)
    val meUpdates: SharedFlow<Me> = _meUpdates.asSharedFlow()

    private val _notices = MutableSharedFlow<PlanNotice>(extraBufferCapacity = 8)
    val notices: SharedFlow<PlanNotice> = _notices.asSharedFlow()

    private var refetch: Job? = null

    init {
        load()
    }

    fun load() {
        _state.update { it.copy(loading = it.plan == null, refreshing = it.plan != null, loadError = null) }
        viewModelScope.launch {
            try {
                val p = api.plan()
                _state.update { it.copy(plan = p, loading = false, refreshing = false) }
            } catch (e: ApiException) {
                _state.update { it.copy(loading = false, refreshing = false, loadError = e.message ?: "") }
            }
        }
    }

    /** The tab was shown again: refetch a plan already on screen (the first load runs from init). */
    fun refreshIfLoaded() {
        val s = _state.value
        if (s.plan != null && !s.loading && !s.refreshing) load()
    }

    /** A change event for this account (weight, settings): refetch once, 300 ms after the last. */
    fun onChangeEvent() {
        refetch?.cancel()
        refetch = viewModelScope.launch {
            delay(300)
            load()
        }
    }

    fun openGoal() = _state.update { it.copy(sheet = PlanSheet.Goal, goalDraft = GoalDraft.from(it.plan?.goal), sheetError = null) }
    fun openMetrics() = _state.update {
        it.copy(sheet = PlanSheet.Metrics, metricsDraft = MetricsDraft.from(it.plan?.metrics ?: PlanMetricsView()), sheetError = null)
    }
    fun openHistory() = _state.update { it.copy(sheet = PlanSheet.History, sheetError = null) }
    fun closeSheet() = _state.update { it.copy(sheet = null, sheetError = null, sheetSaving = false) }

    fun editGoal(f: (GoalDraft) -> GoalDraft) = _state.update { it.copy(goalDraft = f(it.goalDraft), sheetError = null) }
    fun editMetrics(f: (MetricsDraft) -> MetricsDraft) = _state.update { it.copy(metricsDraft = f(it.metricsDraft), sheetError = null) }

    fun saveGoal() {
        val s = _state.value
        if (s.sheetSaving) return
        val input = s.goalDraft.toInput() ?: return
        _state.update { it.copy(sheetSaving = true, sheetError = null) }
        viewModelScope.launch {
            try {
                val p = api.putGoal(input)
                _state.update { it.copy(plan = p, sheet = null, sheetSaving = false) }
            } catch (e: ApiException) {
                _state.update { it.copy(sheetSaving = false, sheetError = goalError(e)) }
            }
        }
    }

    fun saveMetrics() {
        val s = _state.value
        if (s.sheetSaving) return
        val input = s.metricsDraft.toInput() ?: return
        _state.update { it.copy(sheetSaving = true, sheetError = null) }
        viewModelScope.launch {
            try {
                val p = api.putMetrics(input)
                _state.update { it.copy(plan = p, sheet = null, sheetSaving = false) }
            } catch (e: ApiException) {
                _state.update { it.copy(sheetSaving = false, sheetError = e.message) }
            }
        }
    }

    /** The consent-withdrawal path (as the web's Clear): erases all four metrics. */
    fun clearMetrics() {
        if (_state.value.clearing) return
        _state.update { it.copy(clearing = true) }
        viewModelScope.launch {
            try {
                api.clearMetrics()
                val p = api.plan()
                _state.update { it.copy(plan = p, clearing = false, metricsDraft = MetricsDraft(), sheet = null) }
                _notices.tryEmit(PlanNotice.MetricsCleared)
            } catch (e: ApiException) {
                _state.update { it.copy(clearing = false) }
                _notices.tryEmit(PlanNotice.MetricsClearFailed(e.message))
            }
        }
    }

    /** "Apply as my calorie goal": writes the budget, then refetches the plan AND `me`. */
    fun applyBudget() {
        if (_state.value.applying) return
        _state.update { it.copy(applying = true) }
        viewModelScope.launch {
            try {
                api.applyBudget(newKey())
                val p = api.plan()
                val me = meApi.me()
                _state.update { it.copy(plan = p, applying = false) }
                _meUpdates.tryEmit(me)
                _notices.tryEmit(PlanNotice.BudgetApplied)
            } catch (e: ApiException) {
                _state.update { it.copy(applying = false) }
                _notices.tryEmit(PlanNotice.BudgetFailed(e.message))
            }
        }
    }

    fun askAbandon() = _state.update { it.copy(confirmAbandon = true) }
    fun cancelAbandon() = _state.update { it.copy(confirmAbandon = false) }

    fun abandonGoal() {
        if (_state.value.abandoning) return
        _state.update { it.copy(abandoning = true) }
        viewModelScope.launch {
            try {
                api.abandonGoal()
                val p = api.plan()
                _state.update { it.copy(plan = p, abandoning = false, confirmAbandon = false) }
            } catch (e: ApiException) {
                _state.update { it.copy(abandoning = false, confirmAbandon = false) }
                _notices.tryEmit(PlanNotice.Failed(e.message))
            }
        }
    }

    companion object {
        /** A 409 `no-current-weight` reads as the web does; anything else shows the server's detail. */
        fun goalError(e: ApiException): String? =
            if (e.status == 409 && e.problem == "no-current-weight") AppText.NO_CURRENT_WEIGHT else e.message
    }
}
