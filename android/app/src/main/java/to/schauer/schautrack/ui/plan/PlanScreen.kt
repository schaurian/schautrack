package to.schauer.schautrack.ui.plan

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.shell.NavState

/**
 * The Plan tab (L4): metrics, weight goal, budget, chart, weight history.
 * [onMeChanged] takes a fresh `me` after "Apply as my calorie goal".
 *
 * A3 stub: owned by L4 from here on.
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
    Column(modifier.fillMaxSize().testTag("plan-screen")) {
        PageHeader(stringResource(R.string.common__nav_plan))
        PageSkeleton(PageSkeletonVariant.Dashboard)
    }
}
