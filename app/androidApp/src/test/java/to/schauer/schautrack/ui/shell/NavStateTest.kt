package to.schauer.schautrack.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NavStateTest {
    private object Sheet : Overlay

    @Test
    fun `back closes the overlay, then pops the route, then goes to Today, then is unhandled`() {
        val nav = NavState()
        nav.select(Tab.Account)
        nav.push(Route.Admin(AdminSection.Invites))
        nav.open(Sheet)

        assertTrue(nav.back())
        assertNull("overlay closed first", nav.overlay)
        assertEquals(Route.Admin(AdminSection.Invites), nav.route)
        assertEquals(Tab.Account, nav.tab)

        assertTrue(nav.back())
        assertEquals(Route.Root, nav.route)
        assertEquals(Tab.Account, nav.tab)

        assertTrue(nav.back())
        assertEquals(Tab.Today, nav.tab)

        assertFalse(nav.canGoBack)
        assertFalse(nav.back())
    }

    @Test
    fun `each tab keeps its own stack and selecting a tab closes overlays`() {
        val nav = NavState()
        nav.select(Tab.Account)
        nav.push(Route.Admin())
        nav.select(Tab.Settings)
        assertEquals(Route.Root, nav.route)
        nav.open(Sheet)
        nav.select(Tab.Account)
        assertNull(nav.overlay)
        assertEquals(Route.Admin(), nav.route)
        nav.select(Tab.Account)
        assertEquals("re-selecting a tab returns it to its root", Route.Root, nav.route)
    }

    @Test
    fun `replace swaps the top route without growing the stack`() {
        val nav = NavState(Tab.Account)
        nav.push(Route.Admin(AdminSection.Users))
        nav.replace(Route.Admin(AdminSection.Settings))
        assertEquals(Route.Admin(AdminSection.Settings), nav.route)
        assertTrue(nav.back())
        assertEquals(Route.Root, nav.route)
    }

    @Test
    fun `reset goes back to Today and empties every stack and the overlays`() {
        val nav = NavState()
        nav.select(Tab.Account)
        nav.push(Route.Admin())
        nav.select(Tab.Settings)
        nav.open(Sheet)
        nav.reset()
        assertEquals(Tab.Today, nav.tab)
        assertNull(nav.overlay)
        assertFalse(nav.canGoBack)
        nav.select(Tab.Account)
        assertEquals(Route.Root, nav.route)
    }
}
