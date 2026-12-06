package to.schauer.schautrack.ui.settings.sections

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Settings → Saved foods (L2): CRUD of saved foods with emoji, amount and macros. The web shows it inside the AI group.
 *
 * A3 stub: owned by L2 from here on.
 */
@Composable
fun SavedFoodsSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-saved-foods"), RoundedCornerShape(StRadius.xl))
}
