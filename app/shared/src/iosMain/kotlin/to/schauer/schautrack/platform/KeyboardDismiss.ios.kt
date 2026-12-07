package to.schauer.schautrack.platform

import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusManager
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalFocusManager

@Composable
actual fun Modifier.dismissKeyboardOnBlankTap(): Modifier = dismissKeyboardOnBlankTap(LocalFocusManager.current)

/**
 * A tap that no child handled (blank space, a card's padding) clears the focus. Taps a child consumed
 * (a button, the field itself) and drags (scrolling) leave it alone: the Final pass runs after the
 * children, and [waitForUpOrCancellation] answers null for a consumed or dragged-out pointer.
 */
fun Modifier.dismissKeyboardOnBlankTap(focus: FocusManager): Modifier = pointerInput(focus) {
    awaitEachGesture {
        awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Final)
        if (waitForUpOrCancellation(PointerEventPass.Final) != null) focus.clearFocus()
    }
}
