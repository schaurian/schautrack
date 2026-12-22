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

    @Test
    fun `every change is saved, and the saved text restores tab, routes, the Add food sheet and kept values`() {
        var saved: String? = null
        val nav = NavState { saved = it }
        nav.select(Tab.Account)
        nav.push(Route.Admin(AdminSection.Invites))
        nav.keep(VIEWED_DAY_KEY_FOR_TEST, "2026-12-18")
        nav.open(AddFoodOverlay("2026-12-18"))
        nav.open(StepUpOverlay(to.schauer.schautrack.data.http.StepUpRequired(emptySet(), false)) {})

        val back = NavState.restore(saved)
        assertEquals(Tab.Account, back.tab)
        assertEquals(Route.Admin(AdminSection.Invites), back.route)
        assertEquals("the step-up sheet (a callback into a dead ViewModel) is dropped", AddFoodOverlay("2026-12-18"), back.overlay)
        assertEquals("2026-12-18", back.kept(VIEWED_DAY_KEY_FOR_TEST))

        nav.close()
        nav.close()
        assertNull("closing the sheet is saved too", NavState.restore(saved).overlay)
    }

    @Test
    fun `reset forgets kept values, and unreadable saved text starts fresh`() {
        var saved: String? = null
        val nav = NavState { saved = it }
        nav.keep("addfood.draft.2026-12-18", "{}")
        nav.reset()
        assertNull(NavState.restore(saved).kept("addfood.draft.2026-12-18"))
        assertEquals(Tab.Today, NavState.restore("not json").tab)
        assertEquals(Tab.Today, NavState.restore(null).tab)
    }

    private companion object {
        const val VIEWED_DAY_KEY_FOR_TEST = "today.day"
    }
}
