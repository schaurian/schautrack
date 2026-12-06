package to.schauer.schautrack.ui.settings.sections

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Settings → Help & about (L5): replay the tour through [tour] (then switch to Today), versions, legal and report-issue links opened with [openInBrowser] (a Custom Tab).
 *
 * A3 stub: owned by L5 from here on.
 */
@Composable
fun HelpSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    tour: TourController,
    serverUrl: String,
    openInBrowser: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-help"), RoundedCornerShape(StRadius.xl))
}
