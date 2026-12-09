package to.schauer.schautrack.platform

import android.os.Build
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.math.BigDecimal
import java.math.MathContext
import java.text.DecimalFormatSymbols
import java.text.NumberFormat
import java.util.Locale

actual val platformApiLevel: Int get() = Build.VERSION.SDK_INT

actual fun roundSignificant12(n: Double): Double = BigDecimal(n).round(MathContext(12)).toDouble()

actual fun plainDecimalString(v: Double): String = BigDecimal.valueOf(v).stripTrailingZeros().toPlainString()

actual fun deviceUsesDecimalComma(): Boolean = DecimalFormatSymbols.getInstance(Locale.getDefault()).decimalSeparator == ','

/** The app language's locale for output (see formatLanguage); input parsing keeps the device's separator. */
private fun formatLocale(): Locale = Locale.forLanguageTag(formatLocaleTag())

actual fun uiLocaleTag(): String = Locale.getDefault().toLanguageTag()

actual fun formatOneDecimal(v: Double): String =
    NumberFormat.getNumberInstance(formatLocale()).apply {
        minimumFractionDigits = 1; maximumFractionDigits = 1; isGroupingUsed = false
    }.format(v)

actual fun isLetterOrDigitCodePoint(cp: Int): Boolean = Character.isLetterOrDigit(cp)

actual fun isWhitespaceCodePoint(cp: Int): Boolean = Character.isWhitespace(cp)

actual fun qrMatrix(content: String): QrMatrix? = runCatching {
    val m = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.MARGIN to 0))
    QrMatrix(m.width, m.height, BooleanArray(m.width * m.height) { i -> m.get(i % m.width, i / m.width) })
}.getOrNull()

actual fun formatMaxOneDecimal(v: Double): String =
    NumberFormat.getNumberInstance(formatLocale()).apply { maximumFractionDigits = 1; isGroupingUsed = false }.format(v)

actual fun formatGroupedInt(v: Int): String = NumberFormat.getIntegerInstance().apply { isGroupingUsed = true }.format(v)

actual fun logWarning(tag: String, message: String) {
    android.util.Log.w(tag, message)
}

actual fun fullScreenDialogProperties(): androidx.compose.ui.window.DialogProperties =
    androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)
