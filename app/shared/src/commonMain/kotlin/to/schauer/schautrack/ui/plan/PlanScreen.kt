package to.schauer.schautrack.ui.plan

import kotlin.math.roundToLong
import to.schauer.schautrack.data.now
import to.schauer.schautrack.data.plusDays
import to.schauer.schautrack.data.plusWeeks
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StLabel
import to.schauer.schautrack.ui.design.StProgress
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.Tab
import to.schauer.schautrack.ui.today.DayPickerDialog
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.weight.WeightHistorySheet
import kotlinx.datetime.LocalDate

/** The web's no-hue status encoding (Plan.tsx): shape and icon; only danger takes the destructive colour. */
enum class PlanStatus { Success, Warning, Danger, None }

val BMI_STATUS = mapOf("underweight" to PlanStatus.Warning, "normal" to PlanStatus.Success, "overweight" to PlanStatus.Warning, "obese" to PlanStatus.Danger)
val BODY_FAT_STATUS = mapOf(
    "essential" to PlanStatus.Warning, "athletic" to PlanStatus.Success, "fitness" to PlanStatus.Success,
    "average" to PlanStatus.Warning, "obese" to PlanStatus.Danger,
)
val TREND_STATUS = mapOf(
    "ahead" to PlanStatus.Success, "on_track" to PlanStatus.Success, "behind" to PlanStatus.Warning,
    "stalled" to PlanStatus.Warning, "wrong_direction" to PlanStatus.Warning, "insufficient_data" to PlanStatus.None,
)

/** The current calorie goal, named under the budget only when it differs: two equal numbers read as a contradiction (design review r1 #20). */
fun currentGoalBesideBudget(goal: Int?, budget: Int): Int? = goal?.takeIf { it != budget }

/** A setup step's label: a finished one is muted beside its check, never struck through, which read as deleted (design review r1 #20). */
fun setupStepStyle(done: Boolean, base: TextStyle, c: StColors): TextStyle =
    base.copy(color = if (done) c.mutedFg else c.foreground, textDecoration = TextDecoration.None)

/** Percent covered from start to target, clamped 0..100 (works for loss and gain); null without a span or weight. */
fun progressPct(plan: Plan): Float? {
    val g = plan.goal ?: return null
    val cur = plan.currentWeight ?: return null
    val span = g.targetWeight - g.startWeight
    if (span == 0.0) return null
    return (((cur - g.startWeight) / span) * 100).coerceIn(0.0, 100.0).toFloat()
}

@Composable
private fun bmiLabel(k: String) = when (k) {
    "underweight" -> stringResource(Res.string.dashboard__plan_bmicategory_underweight)
    "normal" -> stringResource(Res.string.dashboard__plan_bmicategory_normal)
    "overweight" -> stringResource(Res.string.dashboard__plan_bmicategory_overweight)
    "obese" -> stringResource(Res.string.dashboard__plan_bmicategory_obese)
    else -> k
}

@Composable
private fun bodyFatLabel(k: String) = when (k) {
    "essential" -> stringResource(Res.string.dashboard__plan_bodyfatcategory_essential)
    "athletic" -> stringResource(Res.string.dashboard__plan_bodyfatcategory_athletic)
    "fitness" -> stringResource(Res.string.dashboard__plan_bodyfatcategory_fitness)
    "average" -> stringResource(Res.string.dashboard__plan_bodyfatcategory_average)
    "obese" -> stringResource(Res.string.dashboard__plan_bodyfatcategory_obese)
    else -> k
}

@Composable
private fun trendLabel(k: String) = when (k) {
    "ahead" -> stringResource(Res.string.dashboard__plan_trend_ahead)
    "on_track" -> stringResource(Res.string.dashboard__plan_trend_ontrack)
    "behind" -> stringResource(Res.string.dashboard__plan_trend_behind)
    "stalled" -> stringResource(Res.string.dashboard__plan_trend_stalled)
    "wrong_direction" -> stringResource(Res.string.dashboard__plan_trend_wrongdirection)
    "insufficient_data" -> stringResource(Res.string.dashboard__plan_trend_insufficientdata)
    else -> null
}

@Composable
private fun warningText(code: String, fallback: String) = when (code) {
    "aggressive_rate" -> stringResource(Res.string.dashboard__plan_warnings_aggressive_rate)
    "budget_clamped" -> stringResource(Res.string.dashboard__plan_warnings_budget_clamped)
    "target_obese" -> stringResource(Res.string.dashboard__plan_warnings_target_obese)
    "target_underweight" -> stringResource(Res.string.dashboard__plan_warnings_target_underweight)
    else -> fallback
}

@Composable
private fun activityLabel(k: String) = when (k) {
    "sedentary" -> stringResource(Res.string.dashboard__plan_metricsform_activity_sedentary)
    "light" -> stringResource(Res.string.dashboard__plan_metricsform_activity_light)
    "moderate" -> stringResource(Res.string.dashboard__plan_metricsform_activity_moderate)
    "active" -> stringResource(Res.string.dashboard__plan_metricsform_activity_active)
    "very_active" -> stringResource(Res.string.dashboard__plan_metricsform_activity_veryactive)
    else -> k
}

@Composable
private fun sexLabel(k: String) = when (k) {
    "male" -> stringResource(Res.string.dashboard__plan_metricsform_sexmale)
    "female" -> stringResource(Res.string.dashboard__plan_metricsform_sexfemale)
    "other" -> stringResource(Res.string.dashboard__plan_metricsform_sexother)
    else -> k
}

/** Status as an outline pill in the status colour (web lib/status.ts STATUS_BADGE), with an icon on Plan. */
@Composable
fun StatusBadge(status: PlanStatus, text: String, modifier: Modifier = Modifier, showIcon: Boolean = true) {
    val c = LocalStColors.current
    val fg = when (status) {
        PlanStatus.Success -> c.success; PlanStatus.Warning -> c.warning
        PlanStatus.Danger -> c.destructiveText; PlanStatus.None -> c.mutedFg
    }
    val border = if (status == PlanStatus.None) c.border else fg
    val fill = androidx.compose.ui.graphics.Color.Transparent
    val icon: ImageVector = when (status) {
        PlanStatus.Success -> LucideIcons.Check
        PlanStatus.Warning -> LucideIcons.TriangleAlert
        PlanStatus.Danger -> LucideIcons.CircleAlert
        PlanStatus.None -> LucideIcons.Minus
    }
    val shape = androidx.compose.foundation.shape.CircleShape
    Row(
        modifier.background(fill, shape).border(1.dp, border, shape).padding(horizontal = 8.dp, vertical = 2.dp)
            .testTag("status-badge-${status.name.lowercase()}"),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        if (showIcon) Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(12.dp))
        Text(text, style = MaterialTheme.typography.labelMedium, color = fg, maxLines = 1)
    }
}

/**
 * The Plan tab (L4): metrics, weight goal, budget, chart, weight history.
 * [onMeChanged] takes a fresh `me` after "Apply as my calorie goal".
 *
 * Card order follows the web's Plan.tsx: while any input to the budget is
 * missing, Setup → Your details → Goal → Status; afterwards Status → Chart →
 * Goal → Budget → Your details. The goal and details are edited in sheets.
 */
@Composable
fun PlanScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: PlanViewModel = viewModel(key = "plan-${me.user.id}") { PlanViewModel(apis.plan, apis.me) }
    val s by vm.state.collectAsStateWithLifecycle()
    val onMe by rememberUpdatedState(onMeChanged)
    val toasts = LocalStToastState.current
    val appliedMsg = stringResource(Res.string.dashboard__plan_toastbudgetapplied)
    val applyFailedMsg = stringResource(Res.string.dashboard__plan_toastbudgetapplyfailed)
    val clearedMsg = stringResource(Res.string.dashboard__plan_metricsform_toastcleared)
    val clearFailedMsg = stringResource(Res.string.dashboard__plan_metricsform_toastclearfailed)
    val failedMsg = stringResource(Res.string.common__errors_failedtosave)
    LaunchedEffect(vm) { vm.meUpdates.collect { onMe(it) } }
    // Back on the tab: refetch, as the web refetches on mount (a unit or goal changed in Settings meanwhile).
    LaunchedEffect(vm) { vm.refreshIfLoaded() }
    LaunchedEffect(vm) {
        vm.notices.collect { n ->
            toasts.show(
                when (n) {
                    PlanNotice.BudgetApplied -> appliedMsg
                    is PlanNotice.BudgetFailed -> n.message ?: applyFailedMsg
                    PlanNotice.MetricsCleared -> clearedMsg
                    is PlanNotice.MetricsClearFailed -> n.message ?: clearFailedMsg
                    is PlanNotice.Failed -> n.message ?: failedMsg
                },
            )
        }
    }
    LaunchedEffect(events, me.user.id) {
        events.collect { e ->
            val mine = e.sourceUserId == null || e.sourceUserId == me.user.id
            if (e.isResync || (mine && (e.name == "entry-change" || e.name == "settings-change"))) vm.onChangeEvent()
        }
    }
    val today = remember(me.server.today) { runCatching { LocalDate.parse(me.server.today) }.getOrElse { LocalDate.now() } }

    Column(modifier.fillMaxSize().testTag("plan-screen")) {
        PageHeader(stringResource(Res.string.common__nav_plan))
        val plan = s.plan
        when {
            plan == null && s.loadError != null -> ErrorState(onRetry = vm::load, detail = s.loadError?.ifEmpty { null }, retrying = s.loading)
            plan == null -> Column(Modifier.padding(16.dp)) { PageSkeleton(PageSkeletonVariant.Dashboard) }
            else -> Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 16.dp, bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                if (s.needsSetup) {
                    SetupCard(plan) { nav.select(Tab.Today) }
                    MetricsCard(plan, setup = true, clearing = s.clearing, onEdit = vm::openMetrics, onClear = vm::clearMetrics)
                    GoalCard(plan, onEdit = vm::openGoal, onAbandon = vm::askAbandon)
                    StatusCard(plan, onHistory = vm::openHistory)
                } else {
                    StatusCard(plan, onHistory = vm::openHistory)
                    PlanChartCard(plan, today)
                    GoalCard(plan, onEdit = vm::openGoal, onAbandon = vm::askAbandon)
                    BudgetCard(plan, s.applying, vm::applyBudget) { nav.select(Tab.Settings) }
                    MetricsCard(plan, setup = false, clearing = s.clearing, onEdit = vm::openMetrics, onClear = vm::clearMetrics)
                }
                Text(
                    stringResource(Res.string.dashboard__plan_disclaimer), Modifier.fillMaxWidth(),
                    style = MaterialTheme.typography.bodySmall, color = LocalStColors.current.mutedFg, textAlign = TextAlign.Center,
                )
            }
        }
    }

    when (s.sheet) {
        PlanSheet.Goal -> GoalSheet(s, today, vm)
        PlanSheet.Metrics -> MetricsSheet(s, today, vm)
        PlanSheet.History -> WeightHistorySheet(apis.weight, s.unit, me.user.id, events, onDismiss = vm::closeSheet, onChanged = vm::load)
        null -> Unit
    }
    if (s.confirmAbandon) {
        StAlertDialog(
            title = stringResource(Res.string.dashboard__plan_goalform_abandontitle), text = stringResource(Res.string.dashboard__plan_goalform_abandonbody), confirmLabel = stringResource(Res.string.dashboard__plan_goalform_abandongoal),
            onConfirm = vm::abandonGoal, onDismissRequest = vm::cancelAbandon, destructive = true, loading = s.abandoning,
        )
    }
}

@Composable
private fun CardTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, color = LocalStColors.current.foreground)
}

@Composable
private fun Stat(label: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.bodyMedium, color = LocalStColors.current.mutedFg)
        content()
    }
}

@Composable
private fun BigNumber(value: String, suffix: String? = null, testTag: String? = null) {
    val c = LocalStColors.current
    Text(
        buildAnnotatedString {
            append(value)
            if (suffix != null) withStyle(SpanStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, color = c.mutedFg)) { append(" $suffix") }
        },
        style = MaterialTheme.typography.headlineSmall.copy(letterSpacing = 0.sp), color = c.foreground,
        modifier = if (testTag != null) Modifier.testTag(testTag) else Modifier,
    )
}

@Composable
private fun StatusCard(plan: Plan, onHistory: () -> Unit) {
    val c = LocalStColors.current
    val unit = plan.unit
    StCard(
        Modifier.testTag("plan-status"), title = stringResource(Res.string.dashboard__plan_status_title),
        action = { StButton(stringResource(Res.string.weight_history_title), onHistory, Modifier.testTag("plan-history"), variant = StButtonVariant.Outline, size = StButtonSize.Sm) },
    ) {
        val comp = plan.composition
        val cells = buildList<@Composable () -> Unit> {
            add {
                Stat(stringResource(Res.string.dashboard__plan_status_currentweightlabel)) {
                    BigNumber(plan.currentWeight?.let(::fmtDecimal) ?: "—", unit, "plan-current-weight")
                }
            }
            add {
                Stat(stringResource(Res.string.dashboard__plan_status_bmilabel)) {
                    if (plan.bmi != null) {
                        BigNumber(fmtDecimal(plan.bmi))
                        plan.bmiCategory?.let { StatusBadge(BMI_STATUS[it] ?: PlanStatus.None, bmiLabel(it)) }
                    } else {
                        Text(stringResource(Res.string.dashboard__plan_status_addheightweight), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                    }
                }
            }
            if (comp != null) add {
                Stat(stringResource(Res.string.dashboard__plan_status_bodyfatlabel)) {
                    BigNumber(fmtDecimal(comp.bodyFatPct), "%")
                    comp.category?.let { StatusBadge(BODY_FAT_STATUS[it] ?: PlanStatus.None, bodyFatLabel(it)) }
                    Text(
                        stringResource(Res.string.dashboard__plan_status_leanfatsplit, fmtDecimal(comp.leanMass), unit, fmtDecimal(comp.fatMass)),
                        style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                    )
                    val measured = stringResource(Res.string.dashboard__plan_status_bodyfatmeasured, fmtDay(comp.date))
                    Text(
                        if (comp.stale) "$measured · ${stringResource(Res.string.dashboard__plan_status_bodyfatstale, comp.ageDays)}" else measured,
                        style = MaterialTheme.typography.bodySmall, color = if (comp.stale) c.foreground else c.mutedFg,
                    )
                }
            }
            add {
                Stat(stringResource(Res.string.dashboard__plan_status_healthyrangelabel)) {
                    val r = plan.healthyRange
                    if (r != null) BigNumber("${fmtDecimal(r.min)}–${fmtDecimal(r.max)}", unit)
                    else Text("—", style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(20.dp)) {
            for (pair in cells.chunked(2)) {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    for (cell in pair) Box(Modifier.weight(1f)) { cell() }
                    if (pair.size == 1) Box(Modifier.weight(1f))
                }
            }
        }
        if (plan.goal != null) {
            StSeparator()
            Column(Modifier.testTag("plan-progress"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(Res.string.dashboard__plan_progress_title), Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, color = c.foreground)
                    plan.trend?.status?.let { st -> trendLabel(st)?.let { StatusBadge(TREND_STATUS[st] ?: PlanStatus.None, it) } }
                }
                progressPct(plan)?.let { pct ->
                    StProgress(pct / 100f, track = c.muted)
                    Text(stringResource(Res.string.dashboard__plan_percenttogoal, pct.roundToInt().toString()), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                }
                plan.trend?.projectedDate?.let {
                    Text(stringResource(Res.string.dashboard__plan_progress_projectedlabel, fmtDay(it)), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                }
            }
        }
    }
}

@Composable
private fun SetupCard(plan: Plan, onToday: () -> Unit) {
    val c = LocalStColors.current
    StCard(Modifier.testTag("plan-setup-card")) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.size(40.dp).background(c.muted, CircleShape).border(1.dp, c.border, CircleShape), contentAlignment = Alignment.Center) {
                Icon(PlanIcons.ClipboardList, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(20.dp))
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                CardTitle(stringResource(Res.string.dashboard__plansetup_title))
                Text(stringResource(Res.string.dashboard__plansetup_body), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
        }
        val steps = listOf(
            Triple("details", plan.metrics.complete, stringResource(Res.string.dashboard__plan_metricsform_title)),
            Triple("weight", plan.currentWeight != null, stringResource(Res.string.dashboard__plan_status_currentweightlabel)),
            Triple("goal", plan.goal != null, stringResource(Res.string.dashboard__plan_goalform_title)),
        )
        val shape = RoundedCornerShape(StRadius.lg)
        Column(Modifier.fillMaxWidth().border(1.dp, c.border, shape)) {
            steps.forEachIndexed { i, (key, done, label) ->
                if (i > 0) StSeparator()
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 8.dp).testTag("plan-setup-$key"),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(
                        if (done) LucideIcons.CircleCheck else PlanIcons.Circle, contentDescription = null,
                        tint = if (done) c.foreground else c.mutedFg, modifier = Modifier.size(20.dp),
                    )
                    Text(label, Modifier.weight(1f), style = setupStepStyle(done, MaterialTheme.typography.bodyMedium, c))
                    if (key == "weight" && !done) {
                        StButton(stringResource(Res.string.common__nav_today), onToday, variant = StButtonVariant.Outline, size = StButtonSize.Sm, trailingIcon = PlanIcons.ArrowRight)
                    }
                }
            }
        }
    }
}

@Composable
private fun GoalCard(plan: Plan, onEdit: () -> Unit, onAbandon: () -> Unit) {
    val c = LocalStColors.current
    val unit = plan.unit
    val g = plan.goal
    StCard(Modifier.testTag("plan-goal"), title = stringResource(Res.string.dashboard__plan_goalform_title)) {
        if (g != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Stat(stringResource(Res.string.dashboard__plan_goalform_targetweightlabel), Modifier.weight(1f)) {
                    BigNumber(fmtDecimal(g.targetWeight), unit, "plan-goal-target")
                }
                Stat(stringResource(Res.string.dashboard__plan_goalform_pacelabel), Modifier.weight(1f)) {
                    Text(
                        if (g.paceMode == "date") "${stringResource(Res.string.dashboard__plan_goalform_bydatebutton)} · ${g.targetDate?.let(::fmtDay).orEmpty()}"
                        else "${g.ratePerWeek?.let(::fmtDecimal).orEmpty()} ${stringResource(Res.string.dashboard__plan_goalform_rateunitlabel, unit)}",
                        style = MaterialTheme.typography.bodyLarge, color = c.foreground,
                    )
                }
            }
        }
        if (!plan.metrics.complete) {
            Text(stringResource(Res.string.dashboard__plan_goalform_completedetailshint), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
        for (w in plan.warnings) {
            StAlert(title = null, description = warningText(w.code, w.message), icon = LucideIcons.TriangleAlert)
        }
        plan.computed?.let { comp ->
            ComputedBox(comp.budgetKcal, comp.etaDate, comp.etaWeeks)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StButton(
                if (g == null) stringResource(Res.string.plan_set_goal) else stringResource(Res.string.plan_edit_goal), onEdit, Modifier.testTag("plan-goal-edit"),
                variant = if (g == null) StButtonVariant.Default else StButtonVariant.Outline, icon = if (g == null) null else LucideIcons.Pencil,
            )
            if (g != null) {
                StButton(stringResource(Res.string.dashboard__plan_goalform_abandongoal), onAbandon, Modifier.testTag("plan-goal-abandon"), variant = StButtonVariant.Outline)
            }
        }
    }
}

/** The muted budget / ETA box under the goal (GoalForm.tsx). */
@Composable
private fun ComputedBox(budget: Int, etaDate: String?, etaWeeks: Double) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.lg)
    Row(Modifier.fillMaxWidth().background(c.muted, shape).padding(horizontal = 16.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(stringResource(Res.string.dashboard__plan_goalform_budgetlabel).trim(), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            Text("$budget ${stringResource(Res.string.dashboard__plan_kcalperdayunit)}", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold), color = c.foreground)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(stringResource(Res.string.dashboard__plan_goalform_etalabel).trim(), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            val weeks = etaWeeks.roundToLong().toInt()
            Text(
                buildAnnotatedString {
                    etaDate?.let { withStyle(SpanStyle(fontWeight = FontWeight.SemiBold, color = c.foreground)) { append(fmtDay(it)); append("  ") } }
                    withStyle(SpanStyle(color = c.mutedFg)) { append("~$weeks${pluralStringResource(Res.plurals.dashboard__plan_goalform_weekslabel, weeks)}") }
                },
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
private fun BudgetCard(plan: Plan, applying: Boolean, onApply: () -> Unit, onGoals: () -> Unit) {
    val c = LocalStColors.current
    StCard(Modifier.testTag("plan-budget"), title = stringResource(Res.string.dashboard__plan_recommendedbudget_title)) {
        val comp = plan.computed
        if (comp != null) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    buildAnnotatedString {
                        append(comp.budgetKcal.toString())
                        withStyle(SpanStyle(fontSize = 16.sp, fontWeight = FontWeight.Normal, color = c.mutedFg)) {
                            append(" ${stringResource(Res.string.dashboard__plan_kcalperdayunit)}")
                        }
                    },
                    style = MaterialTheme.typography.displaySmall, color = c.foreground, modifier = Modifier.testTag("plan-budget-kcal"),
                )
                currentGoalBesideBudget(plan.currentCalorieGoal, comp.budgetKcal)?.let {
                    Text(
                        stringResource(Res.string.dashboard__plan_recommendedbudget_currentgoallabel, it), Modifier.testTag("plan-current-goal"),
                        style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                    )
                }
                if (comp.budgetClamped) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(LucideIcons.TriangleAlert, contentDescription = null, tint = c.foreground, modifier = Modifier.size(16.dp))
                        Text(stringResource(Res.string.dashboard__plan_recommendedbudget_clampednotice), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                    }
                }
                val compo = plan.composition
                Text(
                    when {
                        comp.bmrFormula == "katch_mcardle" && compo != null ->
                            stringResource(Res.string.dashboard__plan_recommendedbudget_formulakatch, fmtDecimal(compo.leanMass), plan.unit)
                        compo?.stale == true -> stringResource(Res.string.dashboard__plan_recommendedbudget_formulamifflinstale, compo.ageDays)
                        else -> stringResource(Res.string.dashboard__plan_recommendedbudget_formulamifflin)
                    },
                    style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                )
            }
            StButton(
                stringResource(Res.string.dashboard__plan_recommendedbudget_applybutton), onApply, Modifier.fillMaxWidth().testTag("plan-apply-budget"),
                loading = applying,
            )
            StButton(
                stringResource(Res.string.dashboard__plansetup_goalslink), onGoals, Modifier.fillMaxWidth(),
                variant = StButtonVariant.Ghost, trailingIcon = PlanIcons.ArrowRight,
            )
        } else {
            val help = when {
                plan.goal == null && !plan.metrics.complete -> Res.string.dashboard__plan_budgethelp_needgoalandmetrics
                plan.goal == null -> Res.string.dashboard__plan_budgethelp_needgoal
                !plan.metrics.complete -> Res.string.dashboard__plan_budgethelp_needmetrics
                else -> Res.string.dashboard__plan_budgethelp_unavailable
            }
            Text(stringResource(help), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            StButton(stringResource(Res.string.dashboard__plansetup_goalslink), onGoals, variant = StButtonVariant.Ghost, trailingIcon = PlanIcons.ArrowRight)
        }
    }
}

@Composable
private fun MetricsCard(plan: Plan, setup: Boolean, clearing: Boolean, onEdit: () -> Unit, onClear: () -> Unit) {
    val c = LocalStColors.current
    val m = plan.metrics
    StCard(Modifier.testTag("plan-details"), title = stringResource(Res.string.dashboard__plan_metricsform_title)) {
        val rows = listOf(
            stringResource(Res.string.dashboard__plan_metricsform_heightlabel) to m.heightCm?.let { fmtDecimal(it) },
            stringResource(Res.string.dashboard__plan_metricsform_birthyearlabel) to m.birthYear?.toString(),
            stringResource(Res.string.dashboard__plan_metricsform_sexlabel) to m.sex?.let { sexLabel(it) },
            stringResource(Res.string.dashboard__plan_metricsform_activitylevellabel) to m.activityLevel?.let { activityLabel(it) },
        )
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((label, value) in rows) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                    Text(value ?: "—", style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                }
            }
        }
        if (setup) ConsentNotice()
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StButton(
                stringResource(Res.string.dashboard__plan_metricsform_editlabel), onEdit, Modifier.testTag("plan-details-edit"),
                variant = if (setup) StButtonVariant.Default else StButtonVariant.Outline, icon = LucideIcons.Pencil,
            )
            StButton(
                stringResource(Res.string.dashboard__plan_metricsform_clearbutton), onClear, Modifier.testTag("plan-details-clear"),
                variant = StButtonVariant.Outline, loading = clearing,
                enabled = m.heightCm != null || m.birthYear != null || m.sex != null || m.activityLevel != null,
            )
        }
    }
}

@Composable
private fun GoalSheet(s: PlanState, today: LocalDate, vm: PlanViewModel) {
    val d = s.goalDraft
    val c = LocalStColors.current
    StSheet(
        onDismissRequest = vm::closeSheet, title = stringResource(Res.string.dashboard__plan_goalform_title), testTag = "plan-goal-sheet",
        footer = {
            StButton(
                stringResource(Res.string.common__ui_save), vm::saveGoal, Modifier.fillMaxWidth().testTag("plan-goal-save"),
                enabled = s.goalSavable, loading = s.sheetSaving,
            )
        },
    ) {
        StTextField(
            d.target, { v -> vm.editGoal { it.copy(target = v) } }, label = stringResource(Res.string.dashboard__plan_goalform_targetweightlabel),
            placeholder = "0.0", keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            fieldModifier = Modifier.testTag("goal-target-weight"),
            trailing = { Text(s.unit, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg) },
        )
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StLabel(stringResource(Res.string.dashboard__plan_goalform_pacelabel))
            StToggleGroup(
                selected = d.paceMode,
                items = listOf(
                    "rate" to stringResource(Res.string.dashboard__plan_goalform_byratebutton),
                    "date" to stringResource(Res.string.dashboard__plan_goalform_bydatebutton),
                ),
                onSelect = { m -> vm.editGoal { it.copy(paceMode = m) } }, modifier = Modifier.fillMaxWidth(), fill = true,
                testTagPrefix = "goal-pace",
            )
        }
        if (d.paceMode == "rate") {
            StTextField(
                d.rate, { v -> vm.editGoal { it.copy(rate = v) } }, label = stringResource(Res.string.dashboard__plan_goalform_rateunitlabel, s.unit),
                placeholder = stringResource(Res.string.dashboard__plan_goalform_rateplaceholder),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal), fieldModifier = Modifier.testTag("goal-rate"),
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StLabel(stringResource(Res.string.dashboard__plan_goalform_targetdatelabel))
                var picking by remember { mutableStateOf(false) }
                StButton(
                    d.date.ifEmpty { AppText.DATE_PLACEHOLDER }.let { runCatching { fmtDay(it) }.getOrDefault(it) },
                    onClick = { picking = true },
                    modifier = Modifier.fillMaxWidth().testTag("goal-target-date"), variant = StButtonVariant.Outline, icon = LucideIcons.CalendarDays,
                )
                if (picking) {
                    // A target date is in the future: from the day after the server's today.
                    val start = runCatching { LocalDate.parse(d.date) }.getOrNull() ?: today.plusWeeks(12)
                    DayPickerDialog(
                        initial = start, max = null, min = today.plusDays(1),
                        onPick = { day -> picking = false; vm.editGoal { it.copy(date = day.toString()) } },
                        onDismiss = { picking = false },
                    )
                }
            }
        }
        if (!(s.plan?.metrics?.complete ?: true)) {
            Text(stringResource(Res.string.dashboard__plan_goalform_completedetailshint), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
        s.sheetError?.let { StHelperText(it, isError = true, modifier = Modifier.testTag("plan-sheet-error")) }
    }
}

@Composable
private fun MetricsSheet(s: PlanState, today: LocalDate, vm: PlanViewModel) {
    val d = s.metricsDraft
    val none = stringResource(Res.string.dashboard__plan_metricsform_selectplaceholder)
    StSheet(
        onDismissRequest = vm::closeSheet, title = stringResource(Res.string.dashboard__plan_metricsform_title), testTag = "plan-details-sheet",
        footer = {
            StButton(
                stringResource(Res.string.common__ui_save), vm::saveMetrics, Modifier.fillMaxWidth().testTag("plan-details-save"),
                enabled = d.toInput() != null, loading = s.sheetSaving,
            )
        },
    ) {
        StTextField(
            d.height, { v -> vm.editMetrics { it.copy(height = v) } }, label = stringResource(Res.string.dashboard__plan_metricsform_heightlabel),
            placeholder = stringResource(Res.string.dashboard__plan_metricsform_heightplaceholder),
            // Decimal: iOS maps Number to the digits-only pad, so 175.5 cm or 5.9 ft could not be typed.
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal), fieldModifier = Modifier.testTag("metrics-height"),
        )
        StTextField(
            d.birthYear, { v -> vm.editMetrics { it.copy(birthYear = v) } }, label = stringResource(Res.string.dashboard__plan_metricsform_birthyearlabel),
            placeholder = stringResource(Res.string.dashboard__plan_metricsform_birthyearplaceholder),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), fieldModifier = Modifier.testTag("metrics-birth-year"),
        )
        StSelect(
            d.sex, listOf("" to none, "male" to sexLabel("male"), "female" to sexLabel("female"), "other" to sexLabel("other")),
            { v -> vm.editMetrics { it.copy(sex = v) } }, label = stringResource(Res.string.dashboard__plan_metricsform_sexlabel), testTag = "metrics-sex",
        )
        StSelect(
            d.activity,
            listOf("" to none) + listOf("sedentary", "light", "moderate", "active", "very_active").map { it to activityLabel(it) },
            { v -> vm.editMetrics { it.copy(activity = v) } }, label = stringResource(Res.string.dashboard__plan_metricsform_activitylevellabel),
            testTag = "metrics-activity",
        )
        ConsentNotice()
        s.sheetError?.let { StHelperText(it, isError = true, modifier = Modifier.testTag("plan-sheet-error")) }
    }
}
