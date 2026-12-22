package to.schauer.schautrack.platform

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/**
 * Numbers follow the app language, never the device region: an English app on a
 * German-region phone is "en-DE", whose CLDR separators are the German ones.
 */
class AppLanguageNumbersTest {
    private val saved = Locale.getDefault()

    @After fun restore() = Locale.setDefault(saved)

    // Sweep APP-13: the calorie ring grouped by the JVM default, not the app language.
    @Test
    fun `grouped totals use the app language's separators`() {
        Locale.setDefault(Locale.forLanguageTag("en-DE"))
        assertEquals("2,150", formatGroupedInt(2150))
        Locale.setDefault(Locale.forLanguageTag("de-DE"))
        assertEquals("2.150", formatGroupedInt(2150))
    }

    // Sweep APP-14: "1,500" kcal typed in an English app on a German-region phone was read as 1.5.
    @Test
    fun `typed amounts take a decimal comma only when the app language writes one`() {
        Locale.setDefault(Locale.forLanguageTag("en-DE"))
        assertFalse(inputUsesDecimalComma())
        Locale.setDefault(Locale.forLanguageTag("de-DE"))
        assertTrue(inputUsesDecimalComma())
    }
}
