package to.schauer.schautrack.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired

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
        assertTrue("the step-up sheet comes back (without its retry callback)", back.overlay is StepUpOverlay)
        assertEquals("2026-12-18", back.kept(VIEWED_DAY_KEY_FOR_TEST))

        nav.close()
        nav.close()
        assertNull("closing the sheet is saved too", NavState.restore(saved).overlay)
    }

    // Backlog: the SSO step-up's PKCE verifier lived only in a remembered model, so the system
    // killing the app behind the Custom Tab lost the sheet and the verifier, and the redirect
    // coming back redeemed nothing.
    @Test
    fun `an open step-up sheet and its SSO handoff survive process death, and closing it forgets the verifier`() {
        var saved: String? = null
        val nav = NavState { saved = it }
        val required = StepUpRequired(setOf(StepUpMethod.Oidc, StepUpMethod.Password), totpRequired = true)
        nav.open(StepUpOverlay(required) {})
        nav.keep(NavState.STEP_UP_SSO_KEY, "verifier state")

        val back = NavState.restore(saved)
        val o = back.overlay as StepUpOverlay
        assertEquals(setOf(StepUpMethod.Oidc, StepUpMethod.Password), o.required.methods)
        assertTrue(o.required.totpRequired)
        assertEquals("verifier state", back.kept(NavState.STEP_UP_SSO_KEY))

        nav.close(nav.overlay!!)
        assertNull("a closed sheet's verifier is not kept", NavState.restore(saved).kept(NavState.STEP_UP_SSO_KEY))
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
