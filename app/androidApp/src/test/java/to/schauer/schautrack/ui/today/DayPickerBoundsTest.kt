package to.schauer.schautrack.ui.today

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Backlog 7: the Plan goal's date picker opens on the stored target date with
 * `min` = tomorrow. A goal for 2026-12-31 opened on 2027-01-15 put the opening
 * day's year outside the picker's year range, which Material 3's picker state
 * refuses.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DayPickerBoundsTest {
    @Test
    fun `a passed target date opens on the first selectable day, inside the year range`() {
        val (start, years) = dayPickerBounds(LocalDate(2026, 12, 31), min = LocalDate(2027, 1, 16), max = null)
        assertEquals(LocalDate(2027, 1, 16), start)
        assertTrue(years.toString(), start.year in years)
        // Same year, still before min: opens on min, so Save never returns an unselectable day.
        assertEquals(LocalDate(2027, 3, 2), dayPickerBounds(LocalDate(2027, 2, 1), LocalDate(2027, 3, 2), null).first)
    }

    @Test
    fun `the Today picker keeps its day and caps at today, old days included`() {
        val (start, years) = dayPickerBounds(LocalDate(2026, 12, 20), min = null, max = LocalDate(2026, 12, 23))
        assertEquals(LocalDate(2026, 12, 20), start)
        assertEquals(2000..2026, years)
        val (old, oldYears) = dayPickerBounds(LocalDate(1998, 5, 1), min = null, max = LocalDate(2026, 12, 23))
        assertEquals(LocalDate(1998, 5, 1), old)
        assertTrue(1998 in oldYears)
        assertEquals(LocalDate(2026, 12, 23), dayPickerBounds(LocalDate(2027, 1, 2), null, LocalDate(2026, 12, 23)).first)
    }

    @Test
    fun `the plan picker renders for a goal whose date has passed`() {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                DayPickerDialog(initial = LocalDate(2026, 12, 31), max = null, onPick = {}, onDismiss = {}, min = LocalDate(2027, 1, 16))
            }
        }
        // Material 3's picker state throws in composition when the opening day's year is out of range;
        // composing and idling without an exception is the assertion.
        repeat(10) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
    }
}
