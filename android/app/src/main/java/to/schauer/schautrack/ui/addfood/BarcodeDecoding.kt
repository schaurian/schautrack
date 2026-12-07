package to.schauer.schautrack.ui.addfood

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer

/**
 * Barcode decoding with ZXing core (Decided question 17: no ML Kit, no GMS).
 * Food products carry EAN-13, EAN-8, UPC-A or UPC-E. A 1D reader scans rows,
 * so a frame is tried as is and turned 90°: the phone may hold the code
 * across or along the camera's sensor.
 */
object BarcodeDecoding {
    val FORMATS = listOf(BarcodeFormat.EAN_13, BarcodeFormat.EAN_8, BarcodeFormat.UPC_A, BarcodeFormat.UPC_E)

    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to FORMATS,
        DecodeHintType.TRY_HARDER to true,
    )

    /** 8–13 digits, the web's manual-entry rule (`errorInvalidBarcode`). */
    fun isValidCode(code: String): Boolean = code.length in 8..13 && code.all { it in '0'..'9' }

    /**
     * Decodes a grey (luminance) frame: [data] is row-major with [rowStride]
     * bytes per row (≥ [width]), as CameraX's Y plane delivers it.
     */
    fun decode(data: ByteArray, width: Int, height: Int, rowStride: Int = width): String? {
        decodeOnce(data, rowStride, height, width, height)?.let { return it }
        val rotated = rotate90(data, width, height, rowStride)
        return decodeOnce(rotated, height, width, height, width)
    }

    private fun decodeOnce(data: ByteArray, dataWidth: Int, dataHeight: Int, width: Int, height: Int): String? {
        val source = PlanarYUVLuminanceSource(data, dataWidth, dataHeight, 0, 0, width, height, false)
        val reader = MultiFormatReader().apply { setHints(hints) }
        return try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text?.takeIf(::isValidCode)
        } catch (_: NotFoundException) {
            null
        } catch (_: ReaderException) {
            null
        } finally {
            reader.reset()
        }
    }

    /** Turns a [width]×[height] frame clockwise into a [height]×[width] one (tightly packed). */
    fun rotate90(data: ByteArray, width: Int, height: Int, rowStride: Int = width): ByteArray {
        val out = ByteArray(width * height)
        for (y in 0 until height) {
            val row = y * rowStride
            for (x in 0 until width) out[x * height + (height - 1 - y)] = data[row + x]
        }
        return out
    }
}

/**
 * The scanner's "first stable code": a value counts once it was read in two
 * frames in a row, and then fires once. [reset] arms it again ("Scan another").
 */
class BarcodeDebouncer {
    private var last: String? = null
    private var fired = false

    /** Returns the code to look up, or null. */
    @Synchronized
    fun offer(code: String?): String? {
        if (fired) return null
        if (code == null) {
            last = null
            return null
        }
        if (code == last) {
            fired = true
            return code
        }
        last = code
        return null
    }

    @Synchronized
    fun reset() {
        last = null
        fired = false
    }
}
