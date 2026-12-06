package to.schauer.schautrack.ui.today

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
import to.schauer.schautrack.ui.shell.TourController

/**
 * The Today tab (L1): day view, timeline, friend view, weight row, tour.
 * The FAB opens Add food with `nav.open(AddFoodOverlay(day))`; the entry menu's
 * "Save as food" calls `ui.addfood.saveEntryAsFood`. [onMeChanged] takes the
 * echo of a `me.patch` (onboarding finished).
 *
 * A3 stub: owned by L1 from here on.
 */
@Composable
fun TodayScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    tour: TourController,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().testTag("today-screen")) {
        PageHeader(stringResource(R.string.common__nav_today))
        PageSkeleton(PageSkeletonVariant.Dashboard)
    }
}
