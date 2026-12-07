package to.schauer.schautrack.platform

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.DpSize

/** Runs [onLink] for the link the app was opened with and every later one (Android: the activity's intents). */
@Composable
expect fun IncomingLinksEffect(onLink: (IncomingLink) -> Unit)

/** The window's size in dp (Android: the Configuration's screen size, as before). */
@Composable
expect fun screenSizeDp(): DpSize

/** A launcher: call it to open the picker or camera. */
fun interface Launch {
    operator fun invoke()
}

/** Picks one photo from the library; [onResult] gets it as an encoded JPEG data URI (or null). */
@Composable
expect fun rememberPhotoPicker(onResult: (String?) -> Unit): Launch

/** Takes a photo with the camera (asking for permission first); a data URI, or [onError] when the camera is unavailable or denied. */
@Composable
expect fun rememberPhotoCapture(onResult: (String?) -> Unit, onError: () -> Unit): Launch

/** Picks a photo and reads a food barcode from it; null when there is none. */
@Composable
expect fun rememberBarcodeImagePicker(onResult: (String?) -> Unit): Launch

/** Whether the app may use the camera; asks once on first composition and calls [onDenied] when refused. */
@Composable
expect fun rememberCameraGranted(onDenied: () -> Unit): Boolean

/** A live barcode scanner; [onCode] gets each frame's code (or null), [onError] when the camera fails. */
@Composable
expect fun BarcodeCamera(onCode: (String?) -> Unit, onError: () -> Unit, modifier: Modifier = Modifier)

/** Saves bytes as a file the user names and places; [onResult] says whether it was written. */
fun interface SaveFile {
    operator fun invoke(suggestedName: String)
}

@Composable
expect fun rememberFileSaver(mimeType: String, bytes: () -> ByteArray?, onResult: (Boolean) -> Unit): SaveFile

/** Opens a user-chosen file: its display name and a reader for its bytes. */
@Composable
expect fun rememberFileOpener(mimeTypes: List<String>, onResult: (name: String, read: () -> ByteArray) -> Unit): Launch

/**
 * iOS: a tap no child handled clears the focus, so the keyboard closes (iOS has no back key, and a
 * multi-line field has no Done action). Android: the modifier itself, unchanged behaviour.
 */
@androidx.compose.runtime.Composable
expect fun androidx.compose.ui.Modifier.dismissKeyboardOnBlankTap(): androidx.compose.ui.Modifier
