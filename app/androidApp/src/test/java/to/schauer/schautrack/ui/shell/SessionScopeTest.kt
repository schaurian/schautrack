package to.schauer.schautrack.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.CreationExtras
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource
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

    // Sweep APP-23: a session ViewModel kept the expiry lambda of the composition before an
    // activity recreation, so re-auth never showed. The scope's callback follows the current shell.
    @Test
    fun `the session-expired callback a ViewModel kept reaches the current shell`() {
        val scope = scope("tok-a")
        val kept = scope.onSessionExpired
        var before = 0
        var after = 0
        scope.setSessionExpiredHandler { before++ }
        scope.setSessionExpiredHandler { after++ } // the activity was recreated
        kept()
        assertEquals(0, before)
        assertEquals(1, after)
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
    fun `every connection after the session's first catches up, unless a resync just ran`() = runTest(UnconfinedTestDispatcher()) {
        val time = TestTimeSource()
        val scope = SessionScope("tok-a", FakeApis().apis, clock = time)
        val seen = mutableListOf<ServerEvent>()
        val job = launch { scope.events.collect { seen += it } }
        var meLoads = 0
        val ready = ServerEvent("ready", null)
        val change = ServerEvent("entry-change", 7)
        fun resyncs() = seen.count { it.isResync }

        scope.relay(flowOf(ready, change)) { meLoads++ }
        assertEquals("the session's first connection: the screens just loaded", 0, meLoads)
        assertEquals(listOf(ready, change), seen)

        // A later connection: back from a pause, a drop, or a resume while offline
        // whose ON_START refetch failed. Whatever the gap held was never heard.
        time += 10.seconds
        scope.relay(flowOf(ready)) { meLoads++ }
        assertEquals(1, meLoads)
        assertEquals(1, resyncs())

        // A reconnect right after a resync adds nothing.
        time += 1.seconds
        scope.relay(flowOf(ready)) { meLoads++ }
        assertEquals(1, resyncs())

        // A plain resume: ON_START resyncs, and the stream's ready that follows does not again.
        time += 10.seconds
        scope.onForeground { meLoads++ }
        scope.onForeground { meLoads++ }
        assertEquals(2, resyncs())
        scope.relay(flowOf(ready)) { meLoads++ }
        assertEquals("one fetch per resume, not two", 2, resyncs())

        // Later again: the connection catches up, and a second ready right behind it is coalesced.
        time += 10.seconds
        scope.relay(flowOf(ready, change, ready)) { meLoads++ }
        assertEquals(3, resyncs())
        assertEquals(3, meLoads)
        job.cancel()
    }

    // Backlog: the resync was sent with tryEmit into the 64-slot buffer, so a slow
    // collector with a full buffer lost it, and every screen stayed stale until the next resume.
    @Test
    fun `a resync is not dropped when a slow collector has filled the buffer`() = runTest(UnconfinedTestDispatcher()) {
        val scope = SessionScope("tok-a", FakeApis().apis, overflow = backgroundScope)
        val gate = CompletableDeferred<Unit>()
        val seen = mutableListOf<ServerEvent>()
        val job = launch {
            scope.events.collect {
                gate.await()
                seen += it
            }
        }
        val change = ServerEvent("entry-change", 7)
        repeat(65) { scope.events.tryEmit(change) } // one held by the collector, 64 buffered
        assertFalse("the buffer is full", scope.events.tryEmit(change))

        scope.onForeground {}
        scope.onForeground {}
        gate.complete(Unit)

        assertEquals(65, seen.count { it == change })
        assertEquals(listOf(ServerEvent.Resync), seen.filter { it.isResync })
        job.cancel()
    }
}
