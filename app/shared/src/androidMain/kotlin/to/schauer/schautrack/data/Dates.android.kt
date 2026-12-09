package to.schauer.schautrack.data

import android.text.format.DateFormat
import kotlinx.datetime.LocalDate
import kotlinx.datetime.toJavaLocalDate
import java.text.NumberFormat
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale
import to.schauer.schautrack.platform.formatLanguage
import to.schauer.schautrack.platform.formatLocaleTag

/** Dates and numbers in the app language, not the device region (see formatLanguage). */
private fun formatLocale(): Locale = Locale.forLanguageTag(formatLocaleTag())

private fun mediumDate(): DateTimeFormatter = DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(formatLocale())

actual fun formatDateMedium(date: LocalDate): String = date.toJavaLocalDate().format(mediumDate())

actual fun formatDateSkeleton(date: LocalDate, skeleton: String, localeTag: String): String {
    val locale = Locale.forLanguageTag(formatLanguage(localeTag))
    return DateTimeFormatter.ofPattern(DateFormat.getBestDateTimePattern(locale, skeleton), locale).format(date.toJavaLocalDate())
}

actual fun formatDecimalFixed(value: Double, fractionDigits: Int): String =
    NumberFormat.getNumberInstance(formatLocale()).apply {
        maximumFractionDigits = fractionDigits
        minimumFractionDigits = fractionDigits
    }.format(value)

actual fun formatInstantMedium(iso: String): String? {
    val instant = runCatching { OffsetDateTime.parse(iso).toInstant() }.getOrNull()
        ?: runCatching { Instant.parse(iso) }.getOrNull()
        ?: return null
    return instant.atZone(ZoneId.systemDefault()).toLocalDate().format(mediumDate())
}

actual fun formatRelativeTime(epochMillis: Long): String =
    android.text.format.DateUtils.getRelativeTimeSpanString(
        epochMillis, System.currentTimeMillis(), android.text.format.DateUtils.MINUTE_IN_MILLIS,
    ).toString()
