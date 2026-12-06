package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.CreationExtras
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.fakes.FakeApis
import kotlin.reflect.KClass

/**
 * Round-2 findings 1, 16 and 17: screen ViewModels live in the session's own
 * store, so they never carry one session's token into the next, and the
 * session (with its live-event flow) survives an activity recreation.
 */
class SessionScopeTest {
    private class Probe(val token: String) : ViewModel() {
        var cleared = false
        override fun onCleared() { cleared = true }
    }

    /** What `viewModel(key = "saved-foods-settings") { … }` does under the session's store owner. */
    private fun probe(scope: SessionScope): Probe =
        ViewModelProvider.create(
            scope,
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: KClass<T>, extras: CreationExtras): T = Probe(scope.token) as T
            },
        )["saved-foods-settings", Probe::class]

    private fun scope(token: String) = SessionScope(token, FakeApis().apis)

    @Test
    fun `the same session after a recreation gets the same scope, ViewModels and event flow`() {
        val scopes = SessionScopes()
        val first = scopes.scopeFor("tok-a") { scope("tok-a") }
        val vm = probe(first)
        val again = scopes.scopeFor("tok-a") { scope("tok-a") }
        assertSame("a recreated activity must keep the session (and its live events)", first, again)
        assertSame(first.events, again.events)
        assertSame(vm, probe(again))
        assertFalse(vm.cleared)
    }

    @Test
    fun `another token clears the previous session's ViewModels`() {
        val scopes = SessionScopes()
        val a = scopes.scopeFor("tok-a") { scope("tok-a") }
        val aVm = probe(a)
        val b = scopes.scopeFor("tok-b") { scope("tok-b") }
        assertTrue("the previous session's ViewModels are cleared when the token changes", aVm.cleared)
        val bVm = probe(b)
        assertNotSame(aVm, bVm)
        assertTrue("the next session's ViewModel holds its own token", bVm.token == "tok-b")
    }

    @Test
    fun `signing out clears the session's ViewModels at once`() {
        val scopes = SessionScopes()
        val a = scopes.scopeFor("tok-a") { scope("tok-a") }
        val aVm = probe(a)
        scopes.end()
        assertTrue(aVm.cleared)
        val again = scopes.scopeFor("tok-a") { scope("tok-a") }
        assertNotSame("the same token after a sign-out is a new session", a, again)
    }
}
