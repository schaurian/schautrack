package to.schauer.schautrack.platform

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.util.Consumer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import to.schauer.schautrack.ui.addfood.BarcodeDecoding
import to.schauer.schautrack.ui.addfood.CameraXBarcodeCamera
import to.schauer.schautrack.ui.addfood.ImageEncoder
import to.schauer.schautrack.ui.shell.findActivity
import java.io.File

/** An Android link as the shared code sees it. */
fun Uri.toIncomingLink(): IncomingLink =
    IncomingLink(scheme, path, queryParameterNames.associateWith { getQueryParameter(it).orEmpty() })

@Composable
actual fun IncomingLinksEffect(onLink: (IncomingLink) -> Unit) {
    val activity = LocalContext.current.findActivity()
    val deliver by rememberUpdatedState { intent: Intent? -> intent?.data?.let { onLink(it.toIncomingLink()) } }
    LaunchedEffect(Unit) { deliver(activity?.intent) }
    DisposableEffect(activity) {
        val listener = Consumer<Intent> { deliver(it) }
        (activity as? ComponentActivity)?.addOnNewIntentListener(listener)
        onDispose { (activity as? ComponentActivity)?.removeOnNewIntentListener(listener) }
    }
}

@Composable
actual fun screenSizeDp(): DpSize = LocalConfiguration.current.let { DpSize(it.screenWidthDp.dp, it.screenHeightDp.dp) }

@Composable
actual fun rememberPhotoPicker(onResult: (String?) -> Unit): Launch {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) scope.launch {
            result(withContext(Dispatchers.Default) { runCatching { ImageEncoder.toDataUri(context, uri) }.getOrNull() })
        }
    }
    return Launch { pick.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }
}

@Composable
actual fun rememberPhotoCapture(onResult: (String?) -> Unit, onError: () -> Unit): Launch {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val error by rememberUpdatedState(onError)
    // Saved with the activity: the camera app is in front, so ours may be destroyed and recreated
    // (or its process killed) before the result arrives; a plain remember lost the photo then.
    var pending by rememberSaveable { mutableStateOf<Uri?>(null) }
    val take = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        val uri = pending?.takeIf { ok } ?: return@rememberLauncherForActivityResult
        scope.launch { result(withContext(Dispatchers.Default) { runCatching { ImageEncoder.toDataUri(context, uri) }.getOrNull() }) }
    }
    fun launchCamera() {
        val dir = File(context.cacheDir, "photos").apply { mkdirs() }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", File(dir, "food-${System.currentTimeMillis()}.jpg"))
        pending = uri
        runCatching { take.launch(uri) }.onFailure { error() }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else error()
    }
    return Launch {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) launchCamera()
        else permission.launch(Manifest.permission.CAMERA)
    }
}

@Composable
actual fun rememberBarcodeImagePicker(onResult: (String?) -> Unit): Launch {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val upload = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val code = withContext(Dispatchers.Default) {
                runCatching {
                    val bmp = ImageEncoder.decode(context, uri, maxEdge = 1600)
                    BarcodeDecoding.decode(ImageEncoder.luminance(bmp), bmp.width, bmp.height)
                }.getOrNull()
            }
            result(code)
        }
    }
    return Launch { upload.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }
}

@Composable
actual fun rememberCameraGranted(onDenied: () -> Unit): Boolean {
    val context = LocalContext.current
    val denied by rememberUpdatedState(onDenied)
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        if (!ok) denied()
    }
    LaunchedEffect(Unit) { if (!granted) permission.launch(Manifest.permission.CAMERA) }
    return granted
}

@Composable
actual fun BarcodeCamera(onCode: (String?) -> Unit, onError: () -> Unit, modifier: Modifier) =
    CameraXBarcodeCamera(onCode, onError, modifier)

@Composable
actual fun rememberFileSaver(mimeType: String, bytes: () -> ByteArray?, onResult: (Boolean) -> Unit): SaveFile {
    val context = LocalContext.current
    val read by rememberUpdatedState(bytes)
    val result by rememberUpdatedState(onResult)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(mimeType)) { uri: Uri? ->
        val data = read()
        val saved = uri != null && data != null && runCatching {
            context.contentResolver.openOutputStream(uri)?.use { it.write(data) } != null
        }.getOrDefault(false)
        result(saved)
    }
    return SaveFile { name -> save.launch(name) }
}

@Composable
actual fun rememberFileOpener(mimeTypes: List<String>, onResult: (name: String, read: () -> ByteArray) -> Unit): Launch {
    val context = LocalContext.current
    val result by rememberUpdatedState(onResult)
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            } ?: uri.lastPathSegment.orEmpty()
            result(name) { requireNotNull(context.contentResolver.openInputStream(uri)) { "cannot read $uri" }.use { it.readBytes() } }
        }
    }
    return Launch { pick.launch(mimeTypes.toTypedArray()) }
}

@androidx.compose.runtime.Composable
actual fun androidx.compose.ui.Modifier.dismissKeyboardOnBlankTap(): androidx.compose.ui.Modifier = this
