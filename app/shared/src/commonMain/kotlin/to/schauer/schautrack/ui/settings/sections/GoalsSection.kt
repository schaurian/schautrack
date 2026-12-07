package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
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
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.model.FeaturesPatch
import to.schauer.schautrack.data.model.MacroPatch
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSwitch
import to.schauer.schautrack.ui.design.StSwitchRow
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize

/** One metric's row in the goals form: on/off, the typed goal, limit|target. */
data class GoalRow(val enabled: Boolean, val goal: String, val mode: String)

/**
 * The Goals & tracking form as typed. Built from `me` ([from]); [patchFrom]
 * turns the difference against the last server state into a PATCH /me.
 */
data class GoalsForm(val rows: Map<Metric, GoalRow>, val autoCalc: Boolean, val threshold: String) {
    fun row(m: Metric): GoalRow = rows.getValue(m)

    /** Auto-calc needs calories, protein, carbs and fat on (the web's rule). */
    val canAutoCalc: Boolean
        get() = row(Metric.Calories).enabled && row(Metric.Protein).enabled && row(Metric.Carbs).enabled && row(Metric.Fat).enabled

    companion object {
        fun from(me: Me): GoalsForm = GoalsForm(
            rows = Metric.entries.associateWith { m ->
                GoalRow(me.user.enabled[m], me.user.goals[m]?.toString().orEmpty(), me.user.goalModes[m])
            },
            autoCalc = me.features.autoCalcCalories,
            threshold = me.user.goalThreshold.toString(),
        )
    }
}

/** The goal typed into a field: blank = no goal (null), else a whole number 1..[MAX_GOAL]; anything else is invalid. */
sealed interface ParsedGoal {
    data class Ok(val v: Int?) : ParsedGoal
    data object Invalid : ParsedGoal

    companion object {
        const val MAX_GOAL = 100_000

        fun parse(s: String): ParsedGoal {
            val t = s.trim()
            if (t.isEmpty()) return Ok(null)
            val v = t.toIntOrNull() ?: return Invalid
            return if (v in 1..MAX_GOAL) Ok(v) else Invalid
        }
    }
}

/** A threshold typed into the field: 0..99, else null (not sent: v1 rejects rather than clamps). */
fun parseThreshold(s: String): Int? = s.trim().toIntOrNull()?.takeIf { it in 0..99 }

/**
 * The PATCH /me that turns [base] (the last server state) into [form], with
 * ONLY the leaves that differ (plan L4 test 1): a stale form value must never
 * overwrite a goal changed elsewhere meanwhile. A cleared goal is sent as
 * `null`. Returns null when nothing differs or a changed field is invalid.
 */
fun goalsPatch(base: GoalsForm, form: GoalsForm): MePatch? {
    var invalid = false
    fun <T> leaf(changed: Boolean, v: () -> T?): Optional<T> = if (changed) Optional.Value(v()) else Optional.Absent

    val goals = HashMap<Metric, Optional<Int>>()
    val modes = HashMap<Metric, Optional<String>>()
    val enabled = HashMap<Metric, Optional<Boolean>>()
    for (m in Metric.entries) {
        val b = base.row(m)
        val f = form.row(m)
        val pf = ParsedGoal.parse(f.goal)
        val pb = ParsedGoal.parse(b.goal)
        if (pf != pb) {
            if (pf is ParsedGoal.Ok) goals[m] = Optional.Value(pf.v) else invalid = true
        }
        // Modes and toggles cannot be unset on the server (422 on null): only values are sent.
        if (f.mode != b.mode && f.mode.isNotEmpty()) modes[m] = Optional.Value(f.mode)
        if (f.enabled != b.enabled) enabled[m] = Optional.Value(f.enabled)
    }
    val threshold: Optional<Int> = if (form.threshold.trim() != base.threshold.trim()) {
        parseThreshold(form.threshold)?.let { Optional.Value(it) } ?: run { invalid = true; Optional.Absent }
    } else Optional.Absent
    // Auto-calc on is only sent while it can hold; turning a macro off turns it off on the server.
    val autoCalc: Optional<Boolean> =
        leaf(form.autoCalc != base.autoCalc && (!form.autoCalc || form.canAutoCalc)) { form.autoCalc }

    if (invalid) return null
    fun <T> macroPatch(m: Map<Metric, Optional<T>>): Optional<MacroPatch<T>> =
        if (m.isEmpty()) Optional.Absent else Optional.Value(
            MacroPatch(
                calories = m[Metric.Calories] ?: Optional.Absent,
                protein = m[Metric.Protein] ?: Optional.Absent,
                carbs = m[Metric.Carbs] ?: Optional.Absent,
                fat = m[Metric.Fat] ?: Optional.Absent,
                fiber = m[Metric.Fiber] ?: Optional.Absent,
                sugar = m[Metric.Sugar] ?: Optional.Absent,
            ),
        )
    val patch = MePatch(
        goals = macroPatch(goals),
        goalModes = macroPatch(modes),
        enabled = macroPatch(enabled),
        goalThreshold = threshold,
        autoCalcCalories = autoCalc,
    )
    return patch.takeUnless { it == MePatch() }
}

data class GoalsState(
    val form: GoalsForm,
    /** The last server state the form is diffed against. */
    val base: GoalsForm,
    val bodyFat: Boolean,
    val saving: Boolean = false,
    val error: String? = null,
) {
    val canAutoCalc: Boolean get() = form.canAutoCalc

    /** Fields whose text cannot be sent as typed (shown in error state, not saved). */
    fun invalid(m: Metric): Boolean = ParsedGoal.parse(form.row(m).goal) == ParsedGoal.Invalid
    val thresholdInvalid: Boolean get() = parseThreshold(form.threshold) == null
}

/**
 * Settings → Goals & tracking. Autosaves like the web (1 s after the last
 * edit), sending only the leaves that changed against the last `me` echo;
 * the echo is published on [echoes] for the shell's `me`.
 */
class GoalsViewModel(
    private val api: MeApi,
    initial: Me,
    private val saveDelayMs: Long = 1_000,
) : ViewModel() {
    private val _state = MutableStateFlow(GoalsState(GoalsForm.from(initial), GoalsForm.from(initial), initial.features.bodyFat))
    val state: StateFlow<GoalsState> = _state.asStateFlow()

    private val _echoes = MutableSharedFlow<Me>(extraBufferCapacity = 8)
    val echoes: SharedFlow<Me> = _echoes.asSharedFlow()

    private var pending: Job? = null
    private var inFlight = false

    private fun edit(f: (GoalsForm) -> GoalsForm) {
        _state.update { it.copy(form = f(it.form), error = null) }
        pending?.cancel()
        pending = viewModelScope.launch {
            delay(saveDelayMs)
            save()
        }
    }

    private fun editRow(m: Metric, f: (GoalRow) -> GoalRow) = edit { form -> form.copy(rows = form.rows + (m to f(form.row(m)))) }

    fun setEnabled(m: Metric, on: Boolean) = editRow(m) { it.copy(enabled = on) }
    fun setGoal(m: Metric, text: String) = editRow(m) { it.copy(goal = text) }
    fun setMode(m: Metric, mode: String) = editRow(m) { it.copy(mode = mode) }
    fun setAutoCalc(on: Boolean) = edit { it.copy(autoCalc = on) }
    fun setThreshold(text: String) = edit { it.copy(threshold = text) }

    /** Saves a pending edit now (leaving the screen). */
    fun flush() {
        if (pending?.isActive == true) {
            pending?.cancel()
            viewModelScope.launch { save() }
        }
    }

    suspend fun save() {
        if (inFlight) return
        val sent = _state.value.form
        val patch = goalsPatch(_state.value.base, sent) ?: return
        inFlight = true
        _state.update { it.copy(saving = true) }
        try {
            val echo = api.patch(patch)
            val echoed = GoalsForm.from(echo)
            _state.update { s ->
                // Untouched since the send: show what the server made of it (e.g. auto-calc
                // switched off with a macro). Edited meanwhile: keep the typing; it diffs
                // against the new base on the next save.
                s.copy(form = if (s.form == sent) echoed else s.form, base = echoed, saving = false, bodyFat = echo.features.bodyFat)
            }
            _echoes.tryEmit(echo)
        } catch (e: ApiException) {
            _state.update { it.copy(saving = false, error = e.message) }
        } finally {
            inFlight = false
        }
        if (_state.value.form != sent && pending?.isActive != true) save()
    }

    fun setBodyFat(on: Boolean) {
        val before = _state.value.bodyFat
        _state.update { it.copy(bodyFat = on, error = null) }
        viewModelScope.launch {
            try {
                val echo = api.patch(MePatch(features = Optional.Value(FeaturesPatch(bodyFat = Optional.Value(on)))))
                _state.update { it.copy(bodyFat = echo.features.bodyFat) }
                _echoes.tryEmit(echo)
            } catch (e: ApiException) {
                _state.update { it.copy(bodyFat = before, error = e.message) }
            }
        }
    }

    /** A fresh `me` from elsewhere (another section, Plan's apply-budget): rebase; keep unsaved typing. */
    fun onExternalMe(me: Me) {
        val fresh = GoalsForm.from(me)
        _state.update { s ->
            val clean = s.form == s.base && pending?.isActive != true && !inFlight
            s.copy(form = if (clean) fresh else s.form, base = fresh, bodyFat = me.features.bodyFat)
        }
    }
}

private val MACRO_LABELS = mapOf(
    Metric.Protein to Res.string.common__macros_protein,
    Metric.Carbs to Res.string.common__macros_carbs,
    Metric.Fat to Res.string.common__macros_fat,
    Metric.Fiber to Res.string.common__macros_fiber,
    Metric.Sugar to Res.string.common__macros_sugar,
)

/**
 * Settings → Goals & tracking (L4): calorie and macro goals, modes, threshold, auto-calc, body fat. [onMeChanged] takes the PATCH /me echo.
 * Laid out as the web's MacroSettings card (one row per metric: switch, goal with unit, Limit|Target)
 * followed by the body-fat SwitchRow card.
 */
@Composable
fun GoalsSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: GoalsViewModel = viewModel(key = "settings-goals-${me.user.id}") { GoalsViewModel(apis.me, me) }
    val s by vm.state.collectAsStateWithLifecycle()
    val onMe by rememberUpdatedState(onMeChanged)
    LaunchedEffect(vm) { vm.echoes.collect { onMe(it) } }
    LaunchedEffect(me) { vm.onExternalMe(me) }
    DisposableEffect(vm) { onDispose { vm.flush() } }
    val c = LocalStColors.current

    Column(modifier.fillMaxWidth().testTag("settings-goals"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        StCard(Modifier.testTag("macro-settings-card"), title = stringResource(Res.string.settings__macro_heading)) {
            Column {
                Metric.entries.forEachIndexed { i, m ->
                    if (i > 0) StSeparator()
                    val row = s.form.row(m)
                    val label = if (m == Metric.Calories) stringResource(Res.string.settings__macro_calories) else stringResource(MACRO_LABELS.getValue(m))
                    val unit = stringResource(if (m == Metric.Calories) Res.string.settings__macro_unitkcal else Res.string.settings__macro_unitgram)
                    Column(
                        Modifier.fillMaxWidth().padding(vertical = 8.dp).testTag("macro-row-${m.key}"),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(Modifier.fillMaxWidth().heightIn(min = StSize.control), verticalAlignment = Alignment.CenterVertically) {
                            StSwitch(row.enabled, { vm.setEnabled(m, it) }, testTag = "macro-switch-${m.key}")
                            Text(
                                label, Modifier.padding(start = 12.dp).weight(1f), style = MaterialTheme.typography.bodyLarge,
                                color = if (row.enabled) c.foreground else c.mutedFg,
                            )
                        }
                        // Off rows fade their goal and mode to half, as the web's opacity-50.
                        Row(
                            Modifier.alpha(if (row.enabled) 1f else 0.5f),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            StTextField(
                                row.goal, { vm.setGoal(m, it) },
                                Modifier.width(112.dp),
                                placeholder = stringResource(Res.string.settings__macro_goalplaceholder),
                                enabled = row.enabled,
                                isError = s.invalid(m),
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                fieldModifier = Modifier.testTag("macro-goal-${m.key}"),
                                trailing = { Text(unit, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg) },
                            )
                            StToggleGroup(
                                selected = row.mode.ifEmpty { null },
                                items = listOf(
                                    "limit" to stringResource(Res.string.settings__macro_modelimit),
                                    "target" to stringResource(Res.string.settings__macro_modetarget),
                                ),
                                onSelect = { vm.setMode(m, it) },
                                enabled = row.enabled,
                                testTagPrefix = "macro-mode-${m.key}",
                            )
                        }
                    }
                }
            }
            if (s.canAutoCalc) {
                StSeparator()
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    StSwitchRow(
                        stringResource(Res.string.settings__macro_autocalculate), s.form.autoCalc, vm::setAutoCalc,
                        Modifier.weight(1f), testTag = "macro-autocalc",
                    )
                }
                Text(
                    stringResource(Res.string.settings__macro_autocalcformula),
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace), color = c.mutedFg,
                )
            }
            StSeparator()
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(Res.string.settings__macro_threshold), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, color = c.foreground)
                    StTextField(
                        s.form.threshold, vm::setThreshold, Modifier.width(112.dp),
                        isError = s.thresholdInvalid,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        textAlign = TextAlign.Start,
                        fieldModifier = Modifier.testTag("macro-threshold"),
                        trailing = { Text("%", style = MaterialTheme.typography.bodyMedium, color = c.mutedFg) },
                    )
                }
                Text(stringResource(Res.string.settings__macro_thresholdhelp), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
            s.error?.let { StHelperText(it, isError = true) }
        }
        StCard(Modifier.testTag("body-fat-settings-card")) {
            StSwitchRow(
                stringResource(Res.string.settings__bodyfat_heading), s.bodyFat, vm::setBodyFat,
                description = stringResource(Res.string.settings__bodyfat_description), testTag = "body-fat-switch",
            )
        }
    }
}
