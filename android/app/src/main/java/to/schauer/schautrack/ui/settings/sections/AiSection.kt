package to.schauer.schautrack.ui.settings.sections

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Settings → AI (L5): provider, key, model, daily limit; saved over the session surface. [onStepUp] shows the step-up sheet and retries on success.
 *
 * A3 stub: owned by L5 from here on.
 */
@Composable
fun AiSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    onStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-ai"), RoundedCornerShape(StRadius.xl))
}
