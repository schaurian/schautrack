package to.schauer.schautrack.ui.today

import kotlinx.datetime.DayOfWeek
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Design review r1 #8: the timeline was day dots wrapping 7+7 or 9+5, newest
 * first. It is calendar weeks from the locale's first weekday, oldest on top
 * (the web's lib/weekGrid weekRows).
 */
class TimelineWeeksTest {
    // 2026-12-03 is a Thursday, 2026-12-09 a Wednesday.
    private val days = (3..9).map { LocalDate(2026, 12, it) }.reversed()
    private fun d(day: Int) = LocalDate(2026, 12, day)

    @Test
    fun `weeks run oldest first with every date under its weekday, from a Monday`() {
        assertEquals(
            listOf(
                listOf(null, null, null, d(3), d(4), d(5), d(6)),
                listOf(d(7), d(8), d(9), null, null, null, null),
            ),
            weekRows(days, DayOfWeek.MONDAY),
        )
    }

    @Test
    fun `a Sunday-first locale shifts the columns`() {
        assertEquals(
            listOf(
                listOf(null, null, null, null, d(3), d(4), d(5)),
                listOf(d(6), d(7), d(8), d(9), null, null, null),
            ),
            weekRows(days, DayOfWeek.SUNDAY),
        )
    }

    @Test
    fun `the first weekday follows the region`() {
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("en-US"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("en-GB"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("de-DE"))
        assertEquals(DayOfWeek.MONDAY, firstWeekday("de"))
        assertEquals(DayOfWeek.SUNDAY, firstWeekday("pt_BR"))
    }
}
