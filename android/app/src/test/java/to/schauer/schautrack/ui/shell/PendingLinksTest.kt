package to.schauer.schautrack.ui.shell

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.PendingLinks as PendingDto
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.fakes.FakeEventsApi
import to.schauer.schautrack.fakes.FakeLinksApi

@OptIn(ExperimentalCoroutinesApi::class)
class PendingLinksTest {
    @Test
    fun `the dot turns on for an incoming request and off after a link-change refetch shows none`() = runTest(UnconfinedTestDispatcher()) {
        val links = FakeLinksApi(Links(pending = PendingDto(incoming = listOf(LinkRequest(9, "bo@example.org")))))
        val events = FakeEventsApi()
        val pending = PendingLinks(links)
        val job = pending.watch(backgroundScope, events.flow)

        assertEquals(1, pending.incoming.value)

        links.links = Links()
        events.flow.emit(ServerEvent("entry-change", 7))
        assertEquals("an unrelated event does not refetch", 1, links.calls("links").size)
        assertEquals(1, pending.incoming.value)

        events.flow.emit(ServerEvent("link-change", 9))
        assertEquals(2, links.calls("links").size)
        assertEquals(0, pending.incoming.value)
        job.cancel()
    }
}
