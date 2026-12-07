package to.schauer.schautrack.ui.design

import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import to.schauer.schautrack.AppConfig

/**
 * FLAG_SECURE for a sheet showing a secret, in release builds. Debug builds
 * (the e2e flows and their screenshots) leave it off: a secure window
 * screenshots black. The web shows the same data, so this is defence in depth.
 */
fun secureSheetPolicy(secure: Boolean, debug: Boolean): SecureFlagPolicy =
    if (secure && !debug) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit

actual fun stDialogProperties(secure: Boolean): DialogProperties =
    DialogProperties(usePlatformDefaultWidth = false, securePolicy = secureSheetPolicy(secure, AppConfig.isDebug))

@OptIn(ExperimentalMaterial3Api::class)
actual fun stSheetProperties(secure: Boolean): ModalBottomSheetProperties =
    ModalBottomSheetProperties(securePolicy = secureSheetPolicy(secure, AppConfig.isDebug))
