package to.schauer.schautrack.ui.plan

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt
import androidx.core.content.edit
import to.schauer.schautrack.R
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StProgress
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/** The web's trend badge variants on the Today card: only "wrong direction" is destructive. */
private fun trendVariant(status: String): StBadgeVariant = when (status) {
    "ahead", "on_track" -> StBadgeVariant.Default
    "behind", "stalled" -> StBadgeVariant.Outline
    "wrong_direction" -> StBadgeVariant.Destructive
    else -> StBadgeVariant.Secondary
}

@Composable
private fun cardTrendLabel(k: String): String? = when (k) {
    "ahead" -> stringResource(R.string.dashboard__plan_card_trend_ahead)
    "on_track" -> stringResource(R.string.dashboard__plan_card_trend_ontrack)
    "behind" -> stringResource(R.string.dashboard__plan_card_trend_behind)
    "stalled" -> stringResource(R.string.dashboard__plan_card_trend_stalled)
    "wrong_direction" -> stringResource(R.string.dashboard__plan_card_trend_wrongdirection)
    "insufficient_data" -> stringResource(R.string.dashboard__plan_card_trend_insufficientdata)
    else -> null
}

/**
 * The plan summary card on Today (L4); [onOpenPlan] switches to the Plan tab.
 * As the web's dashboard PlanCard: shown only while a goal is active —
 * current → target, percent to goal, and the history sparkline.
 */
@Composable
fun PlanCard(apis: Apis, me: Me, nav: NavState, onOpenPlan: () -> Unit, modifier: Modifier = Modifier) {
    val plan by produceState<Plan?>(null, me.user.id, me.user.weightUnit, me.user.goals.calories) {
        value = try { apis.plan.plan() } catch (_: ApiException) { null }
    }
    val p = plan ?: return
    val goal = p.goal?.takeIf { it.status == "active" } ?: return
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.xl)
    Column(
        modifier.fillMaxWidth().background(c.card, shape).border(1.dp, c.border, shape)
            .clickable(role = Role.Button, onClick = onOpenPlan).padding(16.dp).testTag("plan-card"),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(R.string.dashboard__plan_card_title), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
            p.trend?.status?.let { st -> cardTrendLabel(st)?.let { StBadge(it, variant = trendVariant(st)) } }
            Icon(LucideIcons.ChevronRight, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
        }
        Text(
            buildAnnotatedString {
                val muted = SpanStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, color = c.mutedFg)
                append(p.currentWeight?.let(::fmtDecimal) ?: "—")
                withStyle(muted) { append(" ${p.unit}") }
                withStyle(SpanStyle(fontWeight = FontWeight.Normal, color = c.mutedFg)) { append("  →  ") }
                append(fmtDecimal(goal.targetWeight))
                withStyle(muted) { append(" ${p.unit}") }
            },
            style = MaterialTheme.typography.headlineSmall.copy(letterSpacing = 0.sp), color = c.cardFg,
        )
        progressPct(p)?.let { pct ->
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.dashboard__plan_percenttogoal, pct.roundToInt().toString()), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                StProgress(pct / 100f)
            }
        }
        PlanSparkline(p)
    }
}

/** The per-account, per-device dismiss flag (the web's localStorage key `schautrack.goalPromptDismissed.<id>`). */
fun goalPromptDismissKey(userId: Long) = "schautrack.goalPromptDismissed.$userId"

private fun prefs(context: Context) = context.getSharedPreferences(PrefsSessionStore.PREFS_NAME, Context.MODE_PRIVATE)

/** Shown while the account has no calorie goal and the prompt was not dismissed on this device. */
fun shouldShowGoalPrompt(me: Me, dismissed: Boolean): Boolean = me.user.goals.calories == null && !dismissed

/**
 * The "set a goal" prompt on Today (L4), dismissed locally as on the web;
 * [onSetGoals] opens Settings → Goals & tracking.
 */
@Composable
fun GoalPromptCard(apis: Apis, me: Me, nav: NavState, onSetGoals: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    var dismissed by remember(me.user.id) { mutableStateOf(prefs(context).getBoolean(goalPromptDismissKey(me.user.id), false)) }
    if (!shouldShowGoalPrompt(me, dismissed)) return
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.xl)
    Row(
        modifier.fillMaxWidth().background(c.card, shape).border(1.dp, c.foreground, shape).padding(16.dp).testTag("goal-prompt-card"),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(LucideIcons.Target, contentDescription = null, tint = c.cardFg, modifier = Modifier.size(20.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.dashboard__goalprompt_title), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
                Text(stringResource(R.string.dashboard__goalprompt_body), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                StButton(
                    stringResource(R.string.dashboard__goalprompt_dismiss),
                    {
                        dismissed = true
                        prefs(context).edit { putBoolean(goalPromptDismissKey(me.user.id), true) }
                    },
                    Modifier.testTag("goal-prompt-dismiss"), variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
                )
                StButton(stringResource(R.string.dashboard__goalprompt_cta), onSetGoals, Modifier.testTag("goal-prompt-cta"), size = StButtonSize.Sm)
            }
        }
    }
}
