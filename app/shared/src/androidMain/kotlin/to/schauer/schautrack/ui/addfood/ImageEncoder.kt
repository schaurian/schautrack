package to.schauer.schautrack.ui.addfood

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Build
import android.util.Base64
import androidx.core.graphics.scale
import java.io.ByteArrayOutputStream
import kotlin.math.max

/**
 * Turns a picked or captured photo into the `data:image/jpeg;base64,…` URI that
 * `POST /api/v1/ai/estimate` expects, downscaled so the upload stays far below
 * the server's 10 MB cap. ImageDecoder (API 28+) also applies EXIF rotation.
 */
object ImageEncoder {
    private const val MAX_EDGE = 1280
    private const val QUALITY = 85

    fun toDataUri(context: Context, uri: Uri): String {
        val bitmap = decode(context, uri)
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.JPEG, QUALITY, out)
        return "data:image/jpeg;base64," + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }

    /** Decodes [uri] with its longest edge at most [maxEdge] (software bitmap, EXIF-rotated on API 28+). */
    fun decode(context: Context, uri: Uri, maxEdge: Int = MAX_EDGE): Bitmap {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val src = ImageDecoder.createSource(context.contentResolver, uri)
            return ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                val edge = max(info.size.width, info.size.height)
                if (edge > maxEdge) {
                    val scale = maxEdge.toFloat() / edge
                    decoder.setTargetSize((info.size.width * scale).toInt(), (info.size.height * scale).toInt())
                }
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            }
        }
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (max(bounds.outWidth, bounds.outHeight) / (sample * 2) >= maxEdge) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val decoded = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
            ?: error("Could not read the image.")
        val edge = max(decoded.width, decoded.height)
        if (edge <= maxEdge) return decoded
        val scale = maxEdge.toFloat() / edge
        return decoded.scale((decoded.width * scale).toInt(), (decoded.height * scale).toInt())
    }

    /** The bitmap as grey bytes (BT.601 luma), for [BarcodeDecoding.decode]. */
    fun luminance(bitmap: Bitmap): ByteArray {
        val w = bitmap.width
        val h = bitmap.height
        val px = IntArray(w * h)
        bitmap.getPixels(px, 0, w, 0, 0, w, h)
        return ByteArray(w * h) { i ->
            val p = px[i]
            ((((p shr 16) and 0xFF) * 299 + ((p shr 8) and 0xFF) * 587 + (p and 0xFF) * 114) / 1000).toByte()
        }
    }
}
