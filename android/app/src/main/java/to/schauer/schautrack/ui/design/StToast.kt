package to.schauer.schautrack.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/** One toast: a message and an optional action ("Undo", "View"). */
class StToast(val message: String, val actionLabel: String?, val onAction: (() -> Unit)?, val durationMs: Long)

/**
 * The app's toast queue (one at a time, newest wins, as sonner shows them on
 * mobile). Each open [StSheet] raises [sheetDepth] and hosts its own
 * [StToastHost], so a toast shows on the TOP window: tapping its action then
 * never lands on a sheet's scrim, and the sheet stays open.
 */
@Stable
class StToastState {
    var current: StToast? by mutableStateOf(null)
        private set

    /** Open sheets; the host whose level equals this one shows the toast. */
    var sheetDepth: Int by mutableIntStateOf(0)
        internal set

    fun show(message: String, actionLabel: String? = null, onAction: (() -> Unit)? = null, durationMs: Long = 5_000) {
        current = StToast(message, actionLabel, onAction, durationMs)
    }

    fun dismiss(toast: StToast? = current) {
        if (toast != null && current === toast) current = null
    }

    /** Runs the action and hides the toast. Sheets are not touched. */
    fun performAction() {
        val t = current ?: return
        current = null
        t.onAction?.invoke()
    }

    /** Whether the host at [level] (0 = the app root, n = the n-th open sheet) shows the toast. */
    fun isShownAt(level: Int): Boolean = current != null && level == sheetDepth

    internal fun enterSheet(): Int = ++sheetDepth
    internal fun leaveSheet() {
        if (sheetDepth > 0) sheetDepth--
    }
}

/** Provided once by the app shell; StSheet and lanes read it. */
val LocalStToastState = staticCompositionLocalOf { StToastState() }

/**
 * The visual toast: `popover` fill, 1dp border, lg radius, text-sm, action as a
 * small button on the right. Place it at the bottom of its window.
 */
@Composable
fun StToastHost(state: StToastState = LocalStToastState.current, modifier: Modifier = Modifier, level: Int = 0) {
    val toast = state.current
    if (toast == null || !state.isShownAt(level)) return
    LaunchedEffect(toast) {
        delay(toast.durationMs)
        state.dismiss(toast)
    }
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.lg)
    Row(
        modifier.fillMaxWidth().padding(16.dp).background(c.popover, shape).border(1.dp, c.border, shape)
            .padding(start = 16.dp, end = 8.dp, top = 6.dp, bottom = 6.dp)
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag("toast"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(toast.message, Modifier.weight(1f).padding(vertical = 8.dp), style = MaterialTheme.typography.bodyMedium, color = c.popoverFg)
        if (toast.actionLabel != null) {
            StButton(toast.actionLabel, { state.performAction() }, size = StButtonSize.Sm, modifier = Modifier.testTag("toast-action"))
        }
    }
}
