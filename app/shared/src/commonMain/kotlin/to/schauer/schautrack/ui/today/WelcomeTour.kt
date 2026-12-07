package to.schauer.schautrack.ui.today

import org.jetbrains.compose.resources.StringResource
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/** One tour step: the web's `onboarding.steps.<key>` strings (eyebrow, title, body, illustration label). */
private class TourStep(val eyebrow: StringResource, val title: StringResource, val body: StringResource, val art: StringResource)

/** The web's five steps; the logging step drops the photo route when the server has no AI estimate. */
private fun tourSteps(ai: Boolean) = listOf(
    TourStep(Res.string.common__onboarding_steps_welcome_eyebrow, Res.string.common__onboarding_steps_welcome_title, Res.string.common__onboarding_steps_welcome_body, Res.string.common__onboarding_steps_welcome_art),
    if (ai) TourStep(Res.string.common__onboarding_steps_log_eyebrow, Res.string.common__onboarding_steps_log_title, Res.string.common__onboarding_steps_log_body, Res.string.common__onboarding_steps_log_art)
    else TourStep(Res.string.common__onboarding_steps_log_eyebrow, Res.string.common__onboarding_steps_log_titlenoai, Res.string.common__onboarding_steps_log_bodynoai, Res.string.common__onboarding_steps_log_artnoai),
    TourStep(Res.string.common__onboarding_steps_day_eyebrow, Res.string.common__onboarding_steps_day_title, Res.string.common__onboarding_steps_day_body, Res.string.common__onboarding_steps_day_art),
    TourStep(Res.string.common__onboarding_steps_plan_eyebrow, Res.string.common__onboarding_steps_plan_title, Res.string.common__onboarding_steps_plan_body, Res.string.common__onboarding_steps_plan_art),
    TourStep(Res.string.common__onboarding_steps_share_eyebrow, Res.string.common__onboarding_steps_share_title, Res.string.common__onboarding_steps_share_body, Res.string.common__onboarding_steps_share_art),
)

/**
 * The first-run tour (web WelcomeTour): a bottom panel over a scrim with a
 * progress ring, eyebrow, title, body, "n of 5", Back / Next / Start tracking,
 * and "Set your goal" on the last step while there is no calorie goal.
 * Closing at any step counts as done, as on the web.
 */
@Composable
fun WelcomeTour(me: Me, onClose: () -> Unit, onSetGoal: () -> Unit) {
    val c = LocalStColors.current
    val steps = tourSteps(me.server.features.aiEstimate)
    var index by rememberSaveable { mutableIntStateOf(0) }
    val step = steps[index]
    val isLast = index == steps.lastIndex
    val goal = me.user.goals.calories ?: me.user.dailyGoal
    val offerGoal = isLast && me.user.enabled.calories && !(goal != null && goal > 0)
    Dialog(onDismissRequest = onClose, properties = to.schauer.schautrack.platform.fullScreenDialogProperties()) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
            val shape = RoundedCornerShape(topStart = StRadius.xl, topEnd = StRadius.xl)
            Column(
                Modifier.widthIn(max = 480.dp).fillMaxWidth().background(c.card, shape).border(1.dp, c.border, shape)
                    .windowInsetsPadding(WindowInsets.navigationBars).padding(20.dp).testTag("welcome-tour"),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ProgressRing(index + 1, steps.size)
                    Text(
                        stringResource(step.eyebrow), Modifier.weight(1f),
                        style = MaterialTheme.typography.labelLarge, color = c.mutedFg,
                    )
                    StIconButton(LucideIcons.X, stringResource(Res.string.common__onboarding_close), onClose, Modifier.testTag("welcome-tour-close"))
                }
                Column(Modifier.padding(top = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }) {
                    Text(
                        stringResource(step.title), Modifier.testTag("welcome-tour-title"),
                        style = MaterialTheme.typography.headlineSmall, color = c.cardFg,
                    )
                    Text(stringResource(step.body), Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                }
                StSeparator(Modifier.padding(top = 20.dp))
                Row(
                    Modifier.fillMaxWidth().padding(top = 16.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        if (offerGoal) "" else stringResource(Res.string.common__onboarding_progress, (index + 1).toString(), steps.size.toString()),
                        Modifier.weight(1f), style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"), color = c.mutedFg,
                    )
                    if (index > 0) StButton(stringResource(Res.string.common__onboarding_back), { index-- }, variant = StButtonVariant.Ghost, modifier = Modifier.testTag("welcome-tour-back"))
                    StButton(
                        stringResource(if (isLast) Res.string.common__onboarding_done else Res.string.common__onboarding_next),
                        { if (isLast) onClose() else index++ },
                        variant = if (offerGoal) StButtonVariant.Ghost else StButtonVariant.Default,
                        modifier = Modifier.testTag("welcome-tour-next"),
                    )
                    if (offerGoal) StButton(stringResource(Res.string.common__onboarding_setgoal), onSetGoal, modifier = Modifier.testTag("welcome-tour-set-goal"))
                }
            }
        }
    }
}

/** The web's progress ring, in foreground on a muted track (no hue). */
@Composable
private fun ProgressRing(current: Int, total: Int) {
    val c = LocalStColors.current
    Box(Modifier.size(46.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(46.dp)) {
            val sw = 3.dp.toPx()
            val inset = sw / 2 + 2.dp.toPx()
            val arc = Size(size.width - inset * 2, size.height - inset * 2)
            drawArc(c.muted, 0f, 360f, false, Offset(inset, inset), arc, style = Stroke(sw))
            drawArc(c.foreground, -90f, 360f * current / total, false, Offset(inset, inset), arc, style = Stroke(sw, cap = StrokeCap.Round))
        }
        Text(current.toString(), style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold, fontFeatureSettings = "tnum"), color = c.foreground)
    }
}
