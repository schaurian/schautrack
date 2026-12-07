package to.schauer.schautrack.ui.design

import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Test

/** Round-2 finding 11: a toast in a sheet never covers the sheet's actions, footer or not. */
class SheetToastClearanceTest {
    @Test
    fun `with a footer the toast is lifted above it`() {
        assertEquals(68.dp to 0.dp, sheetToastClearance(footerHeight = 68.dp, toastHeight = 56.dp, toastShown = true))
    }

    @Test
    fun `without a footer the body gets room for the toast while it shows`() {
        assertEquals(0.dp to 56.dp, sheetToastClearance(footerHeight = null, toastHeight = 56.dp, toastShown = true))
        assertEquals(0.dp to 0.dp, sheetToastClearance(footerHeight = null, toastHeight = 56.dp, toastShown = false))
    }
}
