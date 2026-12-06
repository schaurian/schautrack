package to.schauer.schautrack.ui.admin

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.shell.AdminSection
import to.schauer.schautrack.ui.shell.NavState

/**
 * Administration (L7), pushed from Account as `Route.Admin(section)`: Users,
 * Invites, Settings. Switching tabs is `nav.replace(Route.Admin(other))`;
 * Back is the system Back (the shell pops the route).
 *
 * A3 stub: owned by L7 from here on.
 */
@Composable
fun AdminScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    section: AdminSection,
    serverUrl: String,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().testTag("admin-screen")) {
        PageHeader(stringResource(R.string.common__nav_admin))
        PageSkeleton(PageSkeletonVariant.List)
    }
}
