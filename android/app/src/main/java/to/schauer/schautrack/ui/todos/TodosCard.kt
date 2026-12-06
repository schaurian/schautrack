package to.schauer.schautrack.ui.todos

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.StRadius
import java.time.LocalDate

/**
 * Today's todos card (L3) for [date]; [userId] is the friend being viewed
 * (null = self), and [readOnly] hides every write. Today places it.
 *
 * A3 stub: owned by L3 from here on.
 */
@Composable
fun TodosCard(
    apis: Apis,
    me: Me,
    nav: NavState,
    date: LocalDate,
    userId: Long?,
    readOnly: Boolean,
    events: SharedFlow<ServerEvent>,
    modifier: Modifier = Modifier,
) {
    StSkeleton(modifier.fillMaxWidth().height(128.dp).testTag("todos-card"), RoundedCornerShape(StRadius.xl))
}
