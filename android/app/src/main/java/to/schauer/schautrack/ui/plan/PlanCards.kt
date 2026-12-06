package to.schauer.schautrack.ui.plan

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * The plan summary card on Today (L4); [onOpenPlan] switches to the Plan tab.
 *
 * A3 stub: owned by L4 from here on.
 */
@Composable
fun PlanCard(apis: Apis, me: Me, nav: NavState, onOpenPlan: () -> Unit, modifier: Modifier = Modifier) {
    StSkeleton(modifier.fillMaxWidth().height(96.dp).testTag("plan-card"), RoundedCornerShape(StRadius.xl))
}

/**
 * The "set a goal" prompt on Today (L4), dismissed locally as on the web;
 * [onSetGoals] opens Settings → Goals & tracking.
 *
 * A3 stub: owned by L4 from here on.
 */
@Composable
fun GoalPromptCard(apis: Apis, me: Me, nav: NavState, onSetGoals: () -> Unit, modifier: Modifier = Modifier) {
    StSkeleton(modifier.fillMaxWidth().height(96.dp).testTag("goal-prompt-card"), RoundedCornerShape(StRadius.xl))
}
