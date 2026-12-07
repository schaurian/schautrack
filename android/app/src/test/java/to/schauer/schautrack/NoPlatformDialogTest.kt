package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.ui.today.daySelectable
import java.io.File
import java.time.LocalDate

/**
 * Round-2 finding 10: every overlay is Compose, so it follows the app's theme
 * setting and dark base. A platform (View) dialog follows the system night mode
 * and the XML theme instead.
 */
class NoPlatformDialogTest {
    private val main = File("src/main/java")

    @Test
    fun `no platform View dialogs or toasts in the main source set`() {
        assertTrue("run from the app module", main.isDirectory)
        val pattern = Regex("""android\.app\.(DatePickerDialog|TimePickerDialog|AlertDialog|Dialog\b)|\bTimePickerDialog\(|AlertDialog\.Builder|Toast\.makeText""")
        val offenders = main.walk().filter { it.isFile && it.extension == "kt" }
            .flatMap { f -> f.readLines().mapIndexedNotNull { i, l -> if (pattern.containsMatchIn(l)) "${f.name}:${i + 1}" else null } }
            .toList()
        assertEquals(emptyList<String>(), offenders)
    }

    @Test
    fun `the plan's target date starts the day after today`() {
        val today = LocalDate.parse("2026-12-06")
        assertFalse(daySelectable(today, min = today.plusDays(1), max = null))
        assertTrue(daySelectable(today.plusDays(1), min = today.plusDays(1), max = null))
        assertTrue(daySelectable(today.plusYears(3), min = today.plusDays(1), max = null))
        // Today's and Add food's picker: nothing after the server's today.
        assertTrue(daySelectable(today, min = null, max = today))
        assertFalse(daySelectable(today.plusDays(1), min = null, max = today))
    }
}
