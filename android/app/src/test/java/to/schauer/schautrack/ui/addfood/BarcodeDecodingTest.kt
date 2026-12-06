package to.schauer.schautrack.ui.addfood

import com.google.zxing.BarcodeFormat
import com.google.zxing.oned.EAN13Writer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BarcodeDecodingTest {
    private val code = "4006381333931"

    /** A ZXing-drawn EAN-13 as grey bytes (black 0, white 255), with a white margin. */
    private fun frame(): Triple<ByteArray, Int, Int> {
        val m = EAN13Writer().encode(code, BarcodeFormat.EAN_13, 400, 160)
        val bytes = ByteArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) 0 else 255.toByte() }
        return Triple(bytes, m.width, m.height)
    }

    @Test
    fun `an EAN-13 decodes across the frame`() {
        val (b, w, h) = frame()
        assertEquals(code, BarcodeDecoding.decode(b, w, h))
    }

    @Test
    fun `an EAN-13 held sideways decodes through the 90 degree pass`() {
        val (b, w, h) = frame()
        val turned = BarcodeDecoding.rotate90(b, w, h)
        assertEquals(code, BarcodeDecoding.decode(turned, h, w))
    }

    @Test
    fun `a padded row stride is honoured`() {
        val (b, w, h) = frame()
        val stride = w + 64
        val padded = ByteArray(stride * h) { 255.toByte() }
        for (y in 0 until h) System.arraycopy(b, y * w, padded, y * stride, w)
        assertEquals(code, BarcodeDecoding.decode(padded, w, h, stride))
    }

    @Test
    fun `a blank frame has no code`() {
        assertNull(BarcodeDecoding.decode(ByteArray(200 * 100) { 255.toByte() }, 200, 100))
    }

    /** Plan L2 test 3: codes A, B, B → one lookup, for B. */
    @Test
    fun `the first code read twice in a row fires once`() {
        val d = BarcodeDebouncer()
        val fired = listOf("A", "B", "B", "B", null, "B", "B").mapNotNull { d.offer(it) }
        assertEquals(listOf("B"), fired)
        d.reset()
        assertEquals(listOf("C"), listOf("C", "C").mapNotNull { d.offer(it) })
    }
}
