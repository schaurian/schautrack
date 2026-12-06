package to.schauer.schautrack.ui.settings.sections

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Settings → Preferences (L4): weight unit, timezone, language, and the per-device theme and dark background through [theme].
 *
 * A3 stub: owned by L4 from here on.
 */
@Composable
fun PreferencesSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    theme: ThemeController,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-preferences"), RoundedCornerShape(StRadius.xl))
}
