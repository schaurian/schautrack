package to.schauer.schautrack.data

import kotlinx.datetime.LocalDate
import platform.Foundation.NSDate
import platform.Foundation.NSDateFormatter
import platform.Foundation.NSDateIntervalFormatter
import platform.Foundation.NSDateFormatterMediumStyle
import platform.Foundation.NSDateFormatterNoStyle
import platform.Foundation.NSLocale
import platform.Foundation.NSNumber
import platform.Foundation.NSNumberFormatter
import platform.Foundation.NSNumberFormatterDecimalStyle
import platform.Foundation.NSRelativeDateTimeFormatter
import platform.Foundation.NSTimeZone
import to.schauer.schautrack.platform.formatLanguage
import to.schauer.schautrack.platform.formatNSLocale
import platform.Foundation.dateWithTimeIntervalSince1970
import platform.Foundation.timeZoneForSecondsFromGMT

/** Midnight UTC of [date]; formatted in UTC it is that calendar day in every zone. */
private fun LocalDate.utcNSDate(): NSDate = NSDate.dateWithTimeIntervalSince1970(toEpochDays().toDouble() * 86_400.0)

private fun mediumDateFormatter(): NSDateFormatter = NSDateFormatter().apply {
    dateStyle = NSDateFormatterMediumStyle
    timeStyle = NSDateFormatterNoStyle
    locale = formatNSLocale()
}

actual fun formatDateMedium(date: LocalDate): String =
    mediumDateFormatter().apply { timeZone = NSTimeZone.timeZoneForSecondsFromGMT(0) }.stringFromDate(date.utcNSDate())

actual fun formatDateSkeleton(date: LocalDate, skeleton: String, localeTag: String): String {
    val locale = NSLocale(localeIdentifier = formatLanguage(localeTag))
    val pattern = NSDateFormatter.dateFormatFromTemplate(skeleton, 0u, locale) ?: skeleton
    return NSDateFormatter().apply {
        this.locale = locale
        dateFormat = pattern
        timeZone = NSTimeZone.timeZoneForSecondsFromGMT(0)
    }.stringFromDate(date.utcNSDate())
}

actual fun formatDateRange(first: LocalDate, last: LocalDate, skeleton: String, localeTag: String): String =
    NSDateIntervalFormatter().apply {
        locale = NSLocale(localeIdentifier = formatLanguage(localeTag))
        timeZone = NSTimeZone.timeZoneForSecondsFromGMT(0)
        dateTemplate = skeleton
    }.stringFromDate(first.utcNSDate(), toDate = last.utcNSDate()) ?: "${formatDateSkeleton(first, skeleton, localeTag)} – ${formatDateSkeleton(last, skeleton, localeTag)}"

actual fun formatDecimalFixed(value: Double, fractionDigits: Int): String =
    NSNumberFormatter().apply {
        numberStyle = NSNumberFormatterDecimalStyle
        locale = formatNSLocale()
        minimumFractionDigits = fractionDigits.toULong()
        maximumFractionDigits = fractionDigits.toULong()
    }.stringFromNumber(NSNumber(value)) ?: value.toString()

actual fun formatInstantMedium(iso: String): String? {
    val instant = parseInstantOrNull(iso) ?: return null
    return mediumDateFormatter().stringFromDate(NSDate.dateWithTimeIntervalSince1970(instant.toEpochMilliseconds() / 1000.0))
}

actual fun formatRelativeTime(epochMillis: Long): String =
    NSRelativeDateTimeFormatter().apply { locale = formatNSLocale() }
        .localizedStringForDate(NSDate.dateWithTimeIntervalSince1970(epochMillis / 1000.0), relativeToDate = NSDate())
