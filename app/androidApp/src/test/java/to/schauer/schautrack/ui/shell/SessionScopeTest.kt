package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.CreationExtras
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.model.ServerEvent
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

    // Stale-data bug: the stream is closed in the background, so a return to the
    // foreground must refetch /me and tell every screen to reload.
    @Test
    fun `every start after the first refetches me and emits a resync`() = runTest(UnconfinedTestDispatcher()) {
        val scope = scope("tok-a")
        val seen = mutableListOf<ServerEvent>()
        val job = launch { scope.events.collect { seen += it } }
        var meLoads = 0

        scope.onForeground { meLoads++ }
        assertEquals("the session's first start: the screens load from their init", 0, meLoads)
        assertEquals(emptyList<ServerEvent>(), seen)

        scope.onForeground { meLoads++ }
        assertEquals(1, meLoads)
        assertEquals(listOf(ServerEvent.Resync), seen)

        scope.onForeground { meLoads++ }
        assertEquals(2, meLoads)
        assertEquals(2, seen.count { it.isResync })
        job.cancel()
    }

    @Test
    fun `a reconnect within one foreground period resyncs, the first ready does not`() = runTest(UnconfinedTestDispatcher()) {
        val scope = scope("tok-a")
        val seen = mutableListOf<ServerEvent>()
        val job = launch { scope.events.collect { seen += it } }
        var meLoads = 0
        val ready = ServerEvent("ready", null)
        val change = ServerEvent("entry-change", 7)

        scope.relay(flowOf(ready, change)) { meLoads++ }
        assertEquals(0, meLoads)
        assertEquals(listOf(ready, change), seen)

        seen.clear()
        // Dropped and reconnected: the events of the gap are lost.
        scope.relay(flowOf(ready, change, ready)) { meLoads++ }
        assertEquals(1, meLoads)
        assertEquals(listOf(ready, change, ServerEvent.Resync, ready), seen)
        job.cancel()
    }
}
