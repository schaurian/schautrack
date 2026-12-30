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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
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
import to.schauer.schautrack.data.model.MeUser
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

/** [this] (the echo) with the fields [sent] could not carry (invalid or [blocked]) as they were typed. */
private fun GoalsForm.keepUnsent(sent: GoalsForm, blocked: Map<String, String>): GoalsForm {
    fun unsent(field: String, text: String, valid: Boolean) = !valid || blocked[field] == text
    val rows = rows.mapValues { (m, r) ->
        val typed = sent.row(m).goal
        if (unsent(goalField(m), typed, ParsedGoal.parse(typed) is ParsedGoal.Ok)) r.copy(goal = typed) else r
    }
    val t = if (unsent(goalField(null), sent.threshold, parseThreshold(sent.threshold) != null)) sent.threshold else threshold
    return copy(rows = rows, threshold = t)
}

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
                GoalRow(me.user.enabled[m], me.user.goals[m]?.toString().orEmpty(), resolveMode(m, me.user.goalModes[m]))
            },
            autoCalc = me.features.autoCalcCalories,
            threshold = me.user.goalThreshold.toString(),
        )
    }
}

/**
 * The server sends every mode resolved; a value that is neither "limit" nor "target" (an older
 * server, a stale cache) falls back to the metric's default, [MeUser.DEFAULT_MODES] — protein and
 * fiber targets — so the picker always shows a choice and an untouched form sends no mode.
 */
private fun resolveMode(m: Metric, mode: String): String =
    if (mode == "limit" || mode == "target") mode else MeUser.DEFAULT_MODES[m]

/** The goal typed into a field: blank = no goal (null), else a whole number 1..[MAX_GOAL]; anything else is invalid. */
sealed interface ParsedGoal {
    data class Ok(val v: Int?) : ParsedGoal
    data object Invalid : ParsedGoal

    companion object {
        const val MIN_GOAL = 1

        /**
         * The server's bound for EVERY goal, calories and macros alike (`MaxEntryCalories`,
         * internal/handler/v1_me_goals.go validateMeGoals). A larger one is a 422.
         */
        const val MAX_GOAL = 9_999

        fun parse(s: String): ParsedGoal {
            val t = s.trim()
            if (t.isEmpty()) return Ok(null)
            val v = t.toIntOrNull() ?: return Invalid
            return if (v in MIN_GOAL..MAX_GOAL) Ok(v) else Invalid
        }
    }
}

const val MAX_THRESHOLD = 99

/** A threshold typed into the field: 0..[MAX_THRESHOLD], else null (not sent: v1 rejects rather than clamps). */
fun parseThreshold(s: String): Int? = s.trim().toIntOrNull()?.takeIf { it in 0..MAX_THRESHOLD }

/** The PATCH /me field name of a goal ([Metric]) or of the threshold (null): the 422's `invalid_params` name. */
fun goalField(m: Metric?): String = if (m == null) "goal_threshold" else "goals.${m.key}"

/** The text of [field] in [form] (see [goalField]). */
private fun GoalsForm.text(field: String): String? =
    if (field == goalField(null)) threshold else Metric.entries.firstOrNull { goalField(it) == field }?.let { row(it).goal }

/**
 * The PATCH /me that turns [base] (the last server state) into [form], with
 * ONLY the leaves that differ (plan L4 test 1): a stale form value must never
 * overwrite a goal changed elsewhere meanwhile. A cleared goal is sent as
 * `null`. A field that is invalid as typed, or whose text the server already
 * rejected ([rejected]: field name to that text), is left out so the valid
 * edits beside it still save. Returns null when nothing is left to send.
 */
fun goalsPatch(base: GoalsForm, form: GoalsForm, rejected: Map<String, String> = emptyMap()): MePatch? {
    fun <T> leaf(changed: Boolean, v: () -> T?): Optional<T> = if (changed) Optional.Value(v()) else Optional.Absent
    fun blocked(field: String, text: String) = rejected[field] == text

    val goals = HashMap<Metric, Optional<Int>>()
    val modes = HashMap<Metric, Optional<String>>()
    val enabled = HashMap<Metric, Optional<Boolean>>()
    for (m in Metric.entries) {
        val b = base.row(m)
        val f = form.row(m)
        val pf = ParsedGoal.parse(f.goal)
        val pb = ParsedGoal.parse(b.goal)
        if (pf != pb && pf is ParsedGoal.Ok && !blocked(goalField(m), f.goal)) goals[m] = Optional.Value(pf.v)
        // Modes and toggles cannot be unset on the server (422 on null): only values are sent.
        if (f.mode != b.mode && f.mode.isNotEmpty()) modes[m] = Optional.Value(f.mode)
        if (f.enabled != b.enabled) enabled[m] = Optional.Value(f.enabled)
    }
    val threshold: Optional<Int> =
        if (form.threshold.trim() != base.threshold.trim() && !blocked(goalField(null), form.threshold)) {
            parseThreshold(form.threshold)?.let { Optional.Value(it) } ?: Optional.Absent
        } else Optional.Absent
    // Auto-calc on is only sent while it can hold; turning a macro off turns it off on the server.
    val autoCalc: Optional<Boolean> =
        leaf(form.autoCalc != base.autoCalc && (!form.autoCalc || form.canAutoCalc)) { form.autoCalc }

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
    /** A failure that belongs to no single field. */
    val error: String? = null,
    /** 422 `invalid_params` by field name ([goalField]): the text the server rejected and its reason. */
    val rejected: Map<String, Rejection> = emptyMap(),
) {
    val canAutoCalc: Boolean get() = form.canAutoCalc

    /** Fields whose text cannot be sent as typed (shown in error state, not saved). */
    fun invalid(m: Metric): Boolean = ParsedGoal.parse(form.row(m).goal) == ParsedGoal.Invalid || serverError(goalField(m)) != null
    val thresholdInvalid: Boolean get() = parseThreshold(form.threshold) == null || serverError(goalField(null)) != null

    /** The server's reason for rejecting [field], while it still holds the rejected text. */
    fun serverError(field: String): String? = rejected[field]?.takeIf { form.text(field) == it.text }?.reason

    /** The rejected texts that are still typed, for [goalsPatch]. */
    val blocked: Map<String, String> get() = rejected.filter { (f, r) -> form.text(f) == r.text }.mapValues { it.value.text }
}

/** A field value the server refused (422), and why. */
data class Rejection(val text: String, val reason: String)

/**
 * Settings → Goals & tracking. Autosaves like the web (1 s after the last
 * edit), sending only the leaves that changed against the last `me` echo;
 * the echo goes straight to [onMeChanged] (the shell's `me`). Not through a flow the
 * screen collects: leaving Settings flushes a pending save, and its echo then arrived
 * with nobody collecting and was dropped, leaving the old goal on Today.
 */
class GoalsViewModel(
    private val api: MeApi,
    initial: Me,
    private val saveDelayMs: Long = 1_000,
    private val onMeChanged: (Me) -> Unit = {},
) : ViewModel() {
    private val _state = MutableStateFlow(GoalsState(GoalsForm.from(initial), GoalsForm.from(initial), initial.features.bodyFat))
    val state: StateFlow<GoalsState> = _state.asStateFlow()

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
        val patch = goalsPatch(_state.value.base, sent, _state.value.blocked) ?: return
        inFlight = true
        var again = false
        _state.update { it.copy(saving = true) }
        try {
            val echo = api.patch(patch)
            val echoed = GoalsForm.from(echo)
            _state.update { s ->
                // Untouched since the send: show what the server made of it (e.g. auto-calc
                // switched off with a macro), except fields that were not sent because they
                // are invalid or were rejected: those keep their text and their error.
                // Edited meanwhile: keep the typing; it diffs against the new base next save.
                val shown = if (s.form == sent) echoed.keepUnsent(sent, s.blocked) else s.form
                s.copy(form = shown, base = echoed, saving = false, error = null, bodyFat = echo.features.bodyFat)
            }
            onMeChanged(echo)
        } catch (e: ApiException) {
            // A 422 names its fields: mark each on its own field and save the rest without them
            // (the server rejects the whole body, so the valid leaves beside them did not land).
            val fields = e.invalidParams.mapNotNull { p -> sent.text(p.name)?.let { p.name to Rejection(it, p.reason) } }.toMap()
            _state.update { s ->
                s.copy(saving = false, rejected = s.rejected + fields, error = if (fields.isEmpty() || fields.size < e.invalidParams.size) e.message else null)
            }
            again = fields.isNotEmpty()
        } finally {
            inFlight = false
        }
        // Straight away, not behind the autosave delay: this save may be running inside that job.
        if (again) return save()
        if (_state.value.form != sent && pending?.isActive != true) save()
    }

    fun setBodyFat(on: Boolean) {
        val before = _state.value.bodyFat
        _state.update { it.copy(bodyFat = on, error = null) }
        viewModelScope.launch {
            try {
                val echo = api.patch(MePatch(features = Optional.Value(FeaturesPatch(bodyFat = Optional.Value(on)))))
                _state.update { it.copy(bodyFat = echo.features.bodyFat) }
                onMeChanged(echo)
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
    val vm: GoalsViewModel = viewModel(key = "settings-goals-${me.user.id}") { GoalsViewModel(apis.me, me, onMeChanged = onMeChanged) }
    val s by vm.state.collectAsStateWithLifecycle()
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
                        // On the field's own row, not at the bottom of the card: which goal is wrong, and the range.
                        if (row.enabled && s.invalid(m)) {
                            StHelperText(
                                s.serverError(goalField(m)) ?: stringResource(Res.string.dashboard__entries_fieldrange, ParsedGoal.MIN_GOAL, ParsedGoal.MAX_GOAL),
                                isError = true, modifier = Modifier.testTag("macro-goal-error-${m.key}"),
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
                if (s.thresholdInvalid) {
                    StHelperText(
                        s.serverError(goalField(null)) ?: stringResource(Res.string.dashboard__entries_fieldrange, 0, MAX_THRESHOLD),
                        isError = true, modifier = Modifier.testTag("macro-threshold-error"),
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
