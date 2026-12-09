package to.schauer.schautrack.platform

import kotlinx.datetime.LocalDate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.formatDateMedium
import to.schauer.schautrack.data.formatDecimalFixed
import java.util.Locale

/**
 * Design review #6: numbers and dates follow the app's language, not the
 * device region. An English UI on a German-region phone used to read
 * "73,2 kg", "180,0" and "9. Dec 2026".
 */
class FormatLocaleTest {
    private val saved = Locale.getDefault()

    @After fun restore() = Locale.setDefault(saved)

    @Test
    fun `the format language is the UI language only, English when the app has no strings for it`() {
        assertEquals("en", formatLanguage("en-DE"))
        assertEquals("de", formatLanguage("de_AT"))
        assertEquals("pt", formatLanguage("pt-BR"))
        assertEquals("en", formatLanguage("ja-JP"))
        assertEquals("en", formatLanguage(null))
    }

    @Test
    fun `an English UI on a German region formats English`() {
        Locale.setDefault(Locale.forLanguageTag("en-DE"))
        assertEquals("73.2", formatOneDecimal(73.2))
        assertEquals("180.0", formatDecimalFixed(180.0, 1))
        assertEquals("73.5", formatMaxOneDecimal(73.5))
        assertEquals("Dec 9, 2026", formatDateMedium(LocalDate(2026, 12, 9)))
    }

    @Test
    fun `a German UI formats German`() {
        Locale.setDefault(Locale.forLanguageTag("de-DE"))
        assertEquals("73,2", formatOneDecimal(73.2))
        assertEquals("09.12.2026", formatDateMedium(LocalDate(2026, 12, 9)))
    }
}
