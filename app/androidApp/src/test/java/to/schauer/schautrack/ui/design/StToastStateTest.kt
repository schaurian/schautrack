package to.schauer.schautrack.ui.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The toast shows on the top window, and its action never closes a sheet. */
class StToastStateTest {

    @Test
    fun `with a sheet open the toast shows in the sheet, not under it`() {
        val s = StToastState()
        s.show("Entry deleted", "Undo", {})
        assertTrue(s.isShownAt(0))
        s.enterSheet()
        assertFalse("root host would sit under the sheet's scrim", s.isShownAt(0))
        assertTrue(s.isShownAt(1))
        s.leaveSheet()
        assertTrue(s.isShownAt(0))
    }

    @Test
    fun `undo runs the action, hides the toast and leaves the sheet open`() {
        val s = StToastState()
        var undone = 0
        s.enterSheet()
        s.show("Entry deleted", "Undo", { undone++ })
        s.performAction()
        assertEquals(1, undone)
        assertNull(s.current)
        assertEquals(1, s.sheetDepth)
    }

    @Test
    fun `a newer toast is not dismissed by the older one's timer`() {
        val s = StToastState()
        s.show("first")
        val first = s.current
        s.show("second")
        s.dismiss(first)
        assertEquals("second", s.current?.message)
    }
}
