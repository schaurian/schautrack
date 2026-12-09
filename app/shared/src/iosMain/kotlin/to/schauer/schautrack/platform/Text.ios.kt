package to.schauer.schautrack.platform

import androidx.compose.ui.window.DialogProperties
import platform.Foundation.NSCharacterSet
import platform.Foundation.NSLocale
import platform.Foundation.NSLog
import platform.Foundation.NSNumber
import platform.Foundation.NSNumberFormatter
import platform.Foundation.NSNumberFormatterDecimalStyle
import platform.Foundation.currentLocale
import platform.Foundation.preferredLanguages
import platform.Foundation.decimalSeparator
import qrcode.raw.QRCodeProcessor

/** Passkeys need the app's webcredentials entitlement, which only a signed build with an App ID carries; see IosPlatform. */
actual val platformApiLevel: Int get() = IosPasskeys.apiLevel

actual fun roundSignificant12(n: Double): Double {
    val f = NSNumberFormatter().apply {
        locale = NSLocale(localeIdentifier = "en_US_POSIX")
        usesSignificantDigits = true
        maximumSignificantDigits = 12u
        usesGroupingSeparator = false
    }
    return f.stringFromNumber(NSNumber(n))?.toDoubleOrNull() ?: n
}

/** BigDecimal.valueOf(v) (the shortest repr) with trailing zeros stripped, never in E notation. */
actual fun plainDecimalString(v: Double): String = plainFromRepr(v.toString())

actual fun deviceUsesDecimalComma(): Boolean = NSLocale.currentLocale.decimalSeparator == ","

/**
 * The app language (NSLocale.preferredLanguages, which carries the per-app
 * AppleLanguages choice), not NSLocale.currentLocale: that one is the device
 * REGION's format, so an English UI on a German-region phone read "73,2".
 */
actual fun uiLocaleTag(): String = (NSLocale.preferredLanguages.firstOrNull() as? String) ?: "en"

/** Output formatting in the app language; input keeps accepting the device's separator ([deviceUsesDecimalComma]). */
internal fun formatNSLocale(): NSLocale = NSLocale(localeIdentifier = formatLocaleTag())

private fun decimalFormatter(min: Int, max: Int) = NSNumberFormatter().apply {
    numberStyle = NSNumberFormatterDecimalStyle
    locale = formatNSLocale()
    minimumFractionDigits = min.toULong()
    maximumFractionDigits = max.toULong()
    usesGroupingSeparator = false
}

actual fun formatOneDecimal(v: Double): String = decimalFormatter(1, 1).stringFromNumber(NSNumber(v)) ?: v.toString()

actual fun formatMaxOneDecimal(v: Double): String = decimalFormatter(0, 1).stringFromNumber(NSNumber(v)) ?: v.toString()

actual fun formatGroupedInt(v: Int): String = decimalFormatter(0, 0).apply { usesGroupingSeparator = true }.stringFromNumber(NSNumber(v)) ?: v.toString()

actual fun isLetterOrDigitCodePoint(cp: Int): Boolean = NSCharacterSet.alphanumericCharacterSet.longCharacterIsMember(cp.toUInt())

actual fun isWhitespaceCodePoint(cp: Int): Boolean = NSCharacterSet.whitespaceAndNewlineCharacterSet.longCharacterIsMember(cp.toUInt())

actual fun qrMatrix(content: String): QrMatrix? = runCatching {
    val raw = QRCodeProcessor(content).encode()
    val n = raw.size
    QrMatrix(n, n, BooleanArray(n * n) { i -> raw[i / n][i % n].dark })
}.getOrNull()

actual fun logWarning(tag: String, message: String) {
    NSLog("%@: %@", tag, message)
}

actual fun fullScreenDialogProperties(): DialogProperties = DialogProperties(usePlatformDefaultWidth = false, usePlatformInsets = false)
