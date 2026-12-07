package to.schauer.schautrack.ui.addfood

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.Executors

/** The analyser runs at most this often (plan L2: "a ZXing analyser at most every 250 ms"). */
const val SCAN_INTERVAL_MS = 250L

/**
 * CameraX preview with a ZXing analyser on the back camera. Each analysed
 * frame reports its code (or null) to [onCode] on the main thread; the
 * caller's [BarcodeDebouncer] decides when a code is stable. [onError] runs
 * when no camera can be bound.
 */
@Composable
fun CameraXBarcodeCamera(onCode: (String?) -> Unit, onError: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val code by rememberUpdatedState(onCode)
    val error by rememberUpdatedState(onError)
    val view = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(owner) {
        val executor = Executors.newSingleThreadExecutor()
        val main = Handler(Looper.getMainLooper())
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        var disposed = false
        future.addListener({
            if (disposed) return@addListener
            try {
                val p = future.get().also { provider = it }
                val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                var last = 0L
                analysis.setAnalyzer(executor) { image ->
                    image.use {
                        val now = SystemClock.elapsedRealtime()
                        if (now - last < SCAN_INTERVAL_MS) return@use
                        last = now
                        val plane = it.planes[0]
                        val buf = plane.buffer
                        val bytes = ByteArray(buf.remaining()).also { b -> buf.get(b) }
                        val found = BarcodeDecoding.decode(bytes, it.width, it.height, plane.rowStride)
                        main.post { if (!disposed) code(found) }
                    }
                }
                p.unbindAll()
                p.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (_: Exception) {
                error()
            }
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            disposed = true
            provider?.unbindAll()
            executor.shutdown()
        }
    }
    AndroidView({ view }, modifier)
}
