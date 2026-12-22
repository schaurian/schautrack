package to.schauer.schautrack.data

import kotlinx.datetime.DatePeriod
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.daysUntil
import kotlinx.datetime.minus
import kotlinx.datetime.plus
import kotlinx.datetime.todayIn
import kotlin.time.Clock

// The java.time calls the parity code was written with, over kotlinx-datetime,
// so the shared code (and its tests) read the same on both platforms.

fun LocalDate.plusDays(n: Long): LocalDate = plus(DatePeriod(days = n.toInt()))
fun LocalDate.plusDays(n: Int): LocalDate = plus(DatePeriod(days = n))
fun LocalDate.minusDays(n: Long): LocalDate = minus(DatePeriod(days = n.toInt()))
fun LocalDate.minusDays(n: Int): LocalDate = minus(DatePeriod(days = n))
fun LocalDate.plusWeeks(n: Long): LocalDate = plus(DatePeriod(days = 7 * n.toInt()))
fun LocalDate.plusWeeks(n: Int): LocalDate = plus(DatePeriod(days = 7 * n))
fun LocalDate.plusMonths(n: Long): LocalDate = plus(DatePeriod(months = n.toInt()))
fun LocalDate.minusMonths(n: Long): LocalDate = minus(DatePeriod(months = n.toInt()))
fun LocalDate.isAfter(other: LocalDate): Boolean = this > other
fun LocalDate.isBefore(other: LocalDate): Boolean = this < other
fun LocalDate.toEpochDay(): Long = toEpochDays().toLong()
fun LocalDate.Companion.ofEpochDay(day: Long): LocalDate = fromEpochDays(day.toInt())
fun LocalDate.Companion.of(year: Int, month: Int, day: Int): LocalDate = LocalDate(year, month, day)

/** The device's today (never the "today" the app reasons with: that is `me.server.today`). */
fun LocalDate.Companion.now(): LocalDate = Clock.System.todayIn(TimeZone.currentSystemDefault())

/** Whole days from [from] to [to] (negative when [to] is earlier), as ChronoUnit.DAYS.between. */
fun daysBetween(from: LocalDate, to: LocalDate): Long = from.daysUntil(to).toLong()

/** A date as the web's formatDay prints it: the locale's medium style ("Dec 5, 2026"). */
expect fun formatDateMedium(date: LocalDate): String

/**
 * A date through a CLDR skeleton ("EEEMMMd", "yMMMd") in [localeTag]'s best
 * pattern: Android's DateFormat.getBestDateTimePattern, iOS's dateFormatFromTemplate.
 */
expect fun formatDateSkeleton(date: LocalDate, skeleton: String, localeTag: String): String

/**
 * The range [first]..[last] (both days included) through a CLDR skeleton in [localeTag], as the
 * locale writes a range (the web's `Intl.DateTimeFormat.formatRange`): "Dec 19 – 25",
 * "19.–25. Dez.", "Nov 30 – Dec 6". Android's ICU DateIntervalFormat, iOS's NSDateIntervalFormatter.
 */
expect fun formatDateRange(first: LocalDate, last: LocalDate, skeleton: String, localeTag: String): String

/** [value] with exactly [fractionDigits] decimals in the device locale (NumberFormat / NSNumberFormatter). */
expect fun formatDecimalFixed(value: Double, fractionDigits: Int): String

/** An ISO instant or offset date-time in the device's zone, as a medium date; null when it does not parse. */
expect fun formatInstantMedium(iso: String): String?

/** An RFC 3339 timestamp (`Z` or an offset), or null. */
fun parseInstantOrNull(iso: String): kotlin.time.Instant? = runCatching { kotlin.time.Instant.parse(iso) }.getOrNull()

/** "5 minutes ago" for [epochMillis] relative to now, in the device locale (DateUtils / NSRelativeDateTimeFormatter). */
expect fun formatRelativeTime(epochMillis: Long): String
fun LocalDate.plusYears(n: Long): LocalDate = plus(DatePeriod(years = n.toInt()))
fun LocalDate.minusYears(n: Long): LocalDate = minus(DatePeriod(years = n.toInt()))
