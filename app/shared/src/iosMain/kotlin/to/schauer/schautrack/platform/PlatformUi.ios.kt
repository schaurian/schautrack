@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package to.schauer.schautrack.platform

import platform.darwin.dispatch_async
import platform.darwin.dispatch_queue_create
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.viewinterop.UIKitView
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.useContents
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import platform.AVFoundation.AVAuthorizationStatusAuthorized
import platform.AVFoundation.AVAuthorizationStatusNotDetermined
import platform.AVFoundation.AVCaptureConnection
import platform.AVFoundation.AVCaptureDevice
import platform.AVFoundation.AVCaptureDeviceInput
import platform.AVFoundation.AVCaptureMetadataOutput
import platform.AVFoundation.AVCaptureMetadataOutputObjectsDelegateProtocol
import platform.AVFoundation.AVCaptureOutput
import platform.AVFoundation.AVCaptureSession
import platform.AVFoundation.AVCaptureVideoPreviewLayer
import platform.AVFoundation.AVLayerVideoGravityResizeAspectFill
import platform.AVFoundation.AVMediaTypeVideo
import platform.AVFoundation.AVMetadataMachineReadableCodeObject
import platform.AVFoundation.AVMetadataObjectTypeEAN13Code
import platform.AVFoundation.AVMetadataObjectTypeEAN8Code
import platform.AVFoundation.AVMetadataObjectTypeUPCECode
import platform.AVFoundation.authorizationStatusForMediaType
import platform.AVFoundation.requestAccessForMediaType
import platform.CoreGraphics.CGRectMake
import platform.CoreGraphics.CGSizeMake
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.base64EncodedStringWithOptions
import platform.Foundation.dataWithContentsOfURL
import platform.Foundation.writeToURL
import platform.PhotosUI.PHPickerConfiguration
import platform.PhotosUI.PHPickerFilter
import platform.PhotosUI.PHPickerResult
import platform.PhotosUI.PHPickerViewController
import platform.PhotosUI.PHPickerViewControllerDelegateProtocol
import platform.QuartzCore.CATransaction
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UIKit.UIGraphicsBeginImageContextWithOptions
import platform.UIKit.UIGraphicsEndImageContext
import platform.UIKit.UIGraphicsGetImageFromCurrentImageContext
import platform.UIKit.UIImage
import platform.UIKit.UIImageJPEGRepresentation
import platform.UIKit.UIImagePickerController
import platform.UIKit.UIImagePickerControllerDelegateProtocol
import platform.UIKit.UIImagePickerControllerOriginalImage
import platform.UIKit.UIImagePickerControllerSourceType
import platform.UIKit.UINavigationControllerDelegateProtocol
import platform.UIKit.UIView
import platform.UniformTypeIdentifiers.UTType
import platform.UniformTypeIdentifiers.UTTypeData
import platform.Vision.VNBarcodeObservation
import platform.Vision.VNBarcodeSymbologyEAN13
import platform.Vision.VNBarcodeSymbologyEAN8
import platform.Vision.VNBarcodeSymbologyUPCE
import platform.Vision.VNDetectBarcodesRequest
import platform.Vision.VNImageRequestHandler
import platform.darwin.NSObject
import platform.darwin.dispatch_get_main_queue
import to.schauer.schautrack.data.sys.toByteArray
import to.schauer.schautrack.data.sys.toNSData
import to.schauer.schautrack.ui.addfood.isValidBarcode
import kotlin.math.max
import kotlin.math.roundToInt

@Composable
actual fun IncomingLinksEffect(onLink: (IncomingLink) -> Unit) {
    val deliver by rememberUpdatedState(onLink)
    LaunchedEffect(Unit) { IosLinks.links.collect { deliver(it) } }
}

@Composable
actual fun screenSizeDp(): DpSize {
    val size = LocalWindowInfo.current.containerSize
    return with(LocalDensity.current) { DpSize(size.width.toDp(), size.height.toDp()) }
}

// ---- photos ----

private const val MAX_EDGE = 1280
private const val QUALITY = 0.85

/** Longest edge at most [maxEdge] (never up), orientation baked in by drawing, as Android's ImageDecoder path. */
@OptIn(ExperimentalForeignApi::class)
internal fun UIImage.scaled(maxEdge: Int): UIImage {
    val width = size.useContents { width }
    val height = size.useContents { height }
    val longest = max(width, height)
    val ratio = if (longest <= maxEdge) 1.0 else maxEdge.toDouble() / longest
    val w = (width * ratio).roundToInt().coerceAtLeast(1).toDouble()
    val h = (height * ratio).roundToInt().coerceAtLeast(1).toDouble()
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(w, h), true, 1.0)
    drawInRect(CGRectMake(0.0, 0.0, w, h))
    val out = UIGraphicsGetImageFromCurrentImageContext()
    UIGraphicsEndImageContext()
    return out ?: this
}

/** The `data:image/jpeg;base64,…` URI `POST /api/v1/ai/estimate` takes. */
internal fun UIImage.toDataUri(): String? {
    val jpeg = UIImageJPEGRepresentation(scaled(MAX_EDGE), QUALITY) ?: return null
    return "data:image/jpeg;base64," + jpeg.base64EncodedStringWithOptions(0u)
}

/** Presents PHPicker (no library permission needed) and answers with the picked image's bytes. */
private class PhotoPicker {
    private var delegate: Delegate? = null

    suspend fun pick(): NSData? {
        val host = PlatformHost.presenter() ?: return null
        val answer = CompletableDeferred<NSData?>()
        val d = Delegate(answer).also { delegate = it }
        val config = PHPickerConfiguration().apply {
            filter = PHPickerFilter.imagesFilter
            selectionLimit = 1
        }
        host.presentViewController(PHPickerViewController(config).apply { this.delegate = d }, animated = true, completion = null)
        return try { answer.await() } finally { delegate = null }
    }

    private class Delegate(private val answer: CompletableDeferred<NSData?>) : NSObject(), PHPickerViewControllerDelegateProtocol {
        override fun picker(picker: PHPickerViewController, didFinishPicking: List<*>) {
            picker.dismissViewControllerAnimated(true, null)
            val provider = (didFinishPicking.firstOrNull() as? PHPickerResult)?.itemProvider ?: return run { answer.complete(null); Unit }
            provider.loadDataRepresentationForTypeIdentifier("public.image") { data, _ -> answer.complete(data) }
        }
    }
}

@Composable
actual fun rememberPhotoPicker(onResult: (String?) -> Unit): Launch {
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val picker = remember { PhotoPicker() }
    return remember {
        Launch {
            scope.launch {
                val data = picker.pick() ?: return@launch
                result(withContext(Dispatchers.Default) { UIImage.imageWithData(data)?.toDataUri() })
            }
        }
    }
}

private class CameraCapture {
    private var delegate: Delegate? = null

    suspend fun capture(): UIImage? {
        val host = PlatformHost.presenter() ?: error("no view controller")
        if (!UIImagePickerController.isSourceTypeAvailable(UIImagePickerControllerSourceType.UIImagePickerControllerSourceTypeCamera)) {
            error("no camera")
        }
        val answer = CompletableDeferred<UIImage?>()
        val d = Delegate(answer).also { delegate = it }
        val controller = UIImagePickerController().apply {
            sourceType = UIImagePickerControllerSourceType.UIImagePickerControllerSourceTypeCamera
            this.delegate = d
        }
        host.presentViewController(controller, animated = true, completion = null)
        return try { answer.await() } finally { delegate = null }
    }

    private class Delegate(private val answer: CompletableDeferred<UIImage?>) :
        NSObject(), UIImagePickerControllerDelegateProtocol, UINavigationControllerDelegateProtocol {
        override fun imagePickerController(picker: UIImagePickerController, didFinishPickingMediaWithInfo: Map<Any?, *>) {
            picker.dismissViewControllerAnimated(true, null)
            answer.complete(didFinishPickingMediaWithInfo[UIImagePickerControllerOriginalImage] as? UIImage)
        }

        override fun imagePickerControllerDidCancel(picker: UIImagePickerController) {
            picker.dismissViewControllerAnimated(true, null)
            answer.complete(null)
        }
    }
}

/** Asks for camera access when undetermined; true when granted. */
private suspend fun cameraAccess(): Boolean = when (AVCaptureDevice.authorizationStatusForMediaType(AVMediaTypeVideo)) {
    AVAuthorizationStatusAuthorized -> true
    AVAuthorizationStatusNotDetermined -> {
        val answer = CompletableDeferred<Boolean>()
        AVCaptureDevice.requestAccessForMediaType(AVMediaTypeVideo) { ok -> answer.complete(ok) }
        withContext(Dispatchers.Main) { answer.await() }
    }
    else -> false
}

@Composable
actual fun rememberPhotoCapture(onResult: (String?) -> Unit, onError: () -> Unit): Launch {
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val error by rememberUpdatedState(onError)
    val camera = remember { CameraCapture() }
    return remember {
        Launch {
            scope.launch {
                val image = try {
                    if (!cameraAccess()) error("camera denied")
                    camera.capture()
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    error()
                    return@launch
                } ?: return@launch
                result(withContext(Dispatchers.Default) { image.toDataUri() })
            }
        }
    }
}

// ---- barcodes ----

/** Android's ZXing reports a UPC-A code as 12 digits; iOS reads it as EAN-13 with a leading 0. */
internal fun normalizeBarcode(code: String?): String? {
    val c = code?.trim() ?: return null
    val upcA = if (c.length == 13 && c.startsWith("0")) c.substring(1) else c
    return upcA.takeIf(::isValidBarcode)
}

@OptIn(ExperimentalForeignApi::class)
private fun decodeBarcode(image: UIImage): String? {
    val cg = image.scaled(1600).CGImage ?: return null
    val request = VNDetectBarcodesRequest().apply {
        symbologies = listOf(VNBarcodeSymbologyEAN13, VNBarcodeSymbologyEAN8, VNBarcodeSymbologyUPCE)
    }
    val handler = VNImageRequestHandler(cGImage = cg, options = emptyMap<Any?, Any?>())
    if (!handler.performRequests(listOf(request), null)) return null
    return request.results?.firstNotNullOfOrNull { (it as? VNBarcodeObservation)?.payloadStringValue?.let(::normalizeBarcode) }
}

@Composable
actual fun rememberBarcodeImagePicker(onResult: (String?) -> Unit): Launch {
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val picker = remember { PhotoPicker() }
    return remember {
        Launch {
            scope.launch {
                val data = picker.pick() ?: return@launch
                result(withContext(Dispatchers.Default) { runCatching { UIImage.imageWithData(data)?.let(::decodeBarcode) }.getOrNull() })
            }
        }
    }
}

@Composable
actual fun rememberCameraGranted(onDenied: () -> Unit): Boolean {
    val denied by rememberUpdatedState(onDenied)
    var granted by remember { mutableStateOf(AVCaptureDevice.authorizationStatusForMediaType(AVMediaTypeVideo) == AVAuthorizationStatusAuthorized) }
    LaunchedEffect(Unit) {
        if (!granted) {
            granted = cameraAccess()
            if (!granted) denied()
        }
    }
    return granted
}

@OptIn(ExperimentalForeignApi::class)
private class ScannerView(onCode: (String?) -> Unit, private val onError: () -> Unit) : UIView(frame = CGRectMake(0.0, 0.0, 0.0, 0.0)) {
    private val session = AVCaptureSession()
    private val preview = AVCaptureVideoPreviewLayer(session = session).apply { videoGravity = AVLayerVideoGravityResizeAspectFill }
    private val delegate = MetadataDelegate(onCode)

    init {
        layer.addSublayer(preview)
        val device = AVCaptureDevice.defaultDeviceWithMediaType(AVMediaTypeVideo)
        val input = device?.let { AVCaptureDeviceInput.deviceInputWithDevice(it, null) }
        val output = AVCaptureMetadataOutput()
        if (input == null || !session.canAddInput(input) || !session.canAddOutput(output)) {
            onError()
        } else {
            session.addInput(input)
            session.addOutput(output)
            output.setMetadataObjectsDelegate(delegate, dispatch_get_main_queue())
            output.metadataObjectTypes = listOf(AVMetadataObjectTypeEAN13Code, AVMetadataObjectTypeEAN8Code, AVMetadataObjectTypeUPCECode)
        }
    }

    /**
     * Start and stop run in order on one serial queue, as AVFoundation asks: a start on a
     * worker could land after the main thread's stop (sheet closed, code found at once) and
     * leave the camera running behind a disposed view.
     */
    private val sessionQueue = dispatch_queue_create("to.schauer.schautrack.scanner", null)

    fun start() {
        if (session.inputs.isNotEmpty()) dispatch_async(sessionQueue) { session.startRunning() }
    }

    fun stop() {
        dispatch_async(sessionQueue) { session.stopRunning() }
    }

    override fun layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        preview.setFrame(bounds)
        CATransaction.commit()
    }

    private class MetadataDelegate(private val onCode: (String?) -> Unit) : NSObject(), AVCaptureMetadataOutputObjectsDelegateProtocol {
        override fun captureOutput(output: AVCaptureOutput, didOutputMetadataObjects: List<*>, fromConnection: AVCaptureConnection) {
            val code = didOutputMetadataObjects.firstNotNullOfOrNull { (it as? AVMetadataMachineReadableCodeObject)?.stringValue }
            onCode(normalizeBarcode(code))
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
@Composable
actual fun BarcodeCamera(onCode: (String?) -> Unit, onError: () -> Unit, modifier: Modifier) {
    val code by rememberUpdatedState(onCode)
    val error by rememberUpdatedState(onError)
    val view = remember { ScannerView({ code(it) }, { error() }) }
    DisposableEffect(view) {
        view.start()
        onDispose { view.stop() }
    }
    UIKitView(factory = { view }, modifier = modifier)
}

// ---- files ----

private class DocumentDelegate(private val answer: CompletableDeferred<NSURL?>) : NSObject(), UIDocumentPickerDelegateProtocol {
    override fun documentPicker(controller: UIDocumentPickerViewController, didPickDocumentsAtURLs: List<*>) {
        answer.complete(didPickDocumentsAtURLs.firstOrNull() as? NSURL)
    }

    override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
        answer.complete(null)
    }
}

private class DocumentPicker {
    private var delegate: DocumentDelegate? = null

    suspend fun present(controller: UIDocumentPickerViewController): NSURL? {
        val host = PlatformHost.presenter() ?: return null
        val answer = CompletableDeferred<NSURL?>()
        val d = DocumentDelegate(answer).also { delegate = it }
        controller.delegate = d
        host.presentViewController(controller, animated = true, completion = null)
        return try { answer.await() } finally { delegate = null }
    }
}

@Composable
actual fun rememberFileSaver(mimeType: String, bytes: () -> ByteArray?, onResult: (Boolean) -> Unit): SaveFile {
    val scope = rememberCoroutineScope()
    val read by rememberUpdatedState(bytes)
    val result by rememberUpdatedState(onResult)
    val picker = remember { DocumentPicker() }
    return remember {
        SaveFile { name ->
            scope.launch {
                val data = read()
                if (data == null) { result(false); return@launch }
                val dir = NSURL.fileURLWithPath(NSTemporaryDirectory(), isDirectory = true)
                val file = dir.URLByAppendingPathComponent(name.replace('/', '-')) ?: run { result(false); return@launch }
                val written = withContext(Dispatchers.Default) { data.toNSData().writeToURL(file, atomically = true) }
                if (!written) { result(false); return@launch }
                val picked = picker.present(UIDocumentPickerViewController(forExportingURLs = listOf(file), asCopy = true))
                NSFileManager.defaultManager.removeItemAtURL(file, null)
                result(picked != null)
            }
        }
    }
}

@Composable
actual fun rememberFileOpener(mimeTypes: List<String>, onResult: (name: String, read: () -> ByteArray) -> Unit): Launch {
    val scope = rememberCoroutineScope()
    val result by rememberUpdatedState(onResult)
    val picker = remember { DocumentPicker() }
    return remember {
        Launch {
            scope.launch {
                val types = mimeTypes.mapNotNull { UTType.typeWithMIMEType(it) }.ifEmpty { listOf(UTTypeData) }
                val url = picker.present(UIDocumentPickerViewController(forOpeningContentTypes = types, asCopy = true)) ?: return@launch
                val name = url.lastPathComponent.orEmpty()
                result(name) { NSData.dataWithContentsOfURL(url)?.toByteArray() ?: throw kotlinx.io.IOException("cannot read $name") }
            }
        }
    }
}
