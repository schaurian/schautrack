package to.schauer.schautrack.ui.design

import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.ui.window.DialogProperties

/** iOS has no per-window FLAG_SECURE; [secure] is a no-op here (the web shows the same data). */
actual fun stDialogProperties(secure: Boolean): DialogProperties = DialogProperties(usePlatformDefaultWidth = false)

@OptIn(ExperimentalMaterial3Api::class)
actual fun stSheetProperties(secure: Boolean): ModalBottomSheetProperties = ModalBottomSheetProperties()
