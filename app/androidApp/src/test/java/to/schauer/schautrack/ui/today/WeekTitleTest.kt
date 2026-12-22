package to.schauer.schautrack.ui.today

import kotlinx.datetime.LocalDate
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Sweep finding: the week title was two separately formatted dates joined by " – ", so German
 * read "19. Dez – 25". It is now the locale's own range format, the web's `formatRange`
 * (client/src/lib/weekGrid.test.ts holds the same expectations).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class WeekTitleTest {
    private fun title(a: LocalDate, b: LocalDate, tag: String) = weekTitle(a, b, tag)

    // (?U): \s also matches the thin and narrow no-break spaces CLDR puts around the dash, as JS's \s does.
    private fun assertMatches(re: String, s: String) = assertTrue("\"$s\" !~ /$re/", Regex("(?U)$re").matches(s))

    @Test
    fun `German writes the month once, after the range`() {
        assertMatches("""^19\.\s?–\s?25\. Dez\.$""", title(LocalDate(2026, 12, 19), LocalDate(2026, 12, 25), "de-DE"))
    }

    @Test
    fun `English keeps one month within a month and both across months`() {
        assertMatches("""^Dec 7\s–\s13$""", title(LocalDate(2026, 12, 7), LocalDate(2026, 12, 13), "en-US"))
        assertMatches("""^Nov 30\s–\sDec 6$""", title(LocalDate(2026, 11, 30), LocalDate(2026, 12, 6), "en-US"))
    }
}
