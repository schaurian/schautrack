package to.schauer.schautrack.ui.sharing

import to.schauer.schautrack.data.api.LinksApi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.PendingLinks
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.data.model.SharesPatch
import to.schauer.schautrack.fakes.FakeEventsApi
import to.schauer.schautrack.fakes.FakeLinksApi
import to.schauer.schautrack.ui.MainDispatcherRule

@OptIn(ExperimentalCoroutinesApi::class)
class SharingViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val bo = Link(userId = 7, email = "bo@example.org", sharesToThem = Shares(nutrition = true), sharesWithMe = Shares(weight = true))

    private fun links(slots: Int = 1, max: Int = 2) = Links(
        data = listOf(bo),
        pending = PendingLinks(incoming = listOf(LinkRequest(31, "cy@example.org")), outgoing = listOf(LinkRequest(32, "di@example.org"))),
        maxLinks = max,
        availableSlots = slots,
    )

    // Sweep APP-24: a double tap on Accept sent a second POST, which 404'd and toasted an error.
    @Test
    fun `a request answers once while its first answer is in flight`() {
        val api = FakeLinksApi(links())
        val gate = CompletableDeferred<Unit>()
        val slow = object : LinksApi by api {
            override suspend fun accept(requestId: Long, idempotencyKey: String): Link {
                gate.await()
                return api.accept(requestId, idempotencyKey)
            }
        }
        val vm = SharingViewModel(slow)
        vm.accept(31)
        assertTrue(31L in vm.state.value.busyRequests)
        vm.accept(31)
        vm.decline(31)
        gate.complete(Unit)
        assertEquals(1, api.calls("accept").size)
        assertTrue(api.calls("dismiss").isEmpty())
        assertFalse(31L in vm.state.value.busyRequests)
    }

    @Test
    fun `no free slot disables the invite and sends nothing, max_links stays on the state`() {
        val api = FakeLinksApi(links(slots = 0, max = 1))
        val vm = SharingViewModel(api)
        assertFalse(vm.state.value.canInvite)
        assertEquals(1, vm.state.value.links.maxLinks)

        vm.setEmail("ed@example.org")
        vm.sendRequest()
        assertTrue("no request at 0 slots", api.calls("request").isEmpty())
    }

    @Test
    fun `a free slot sends the trimmed email once and clears the field`() {
        val api = FakeLinksApi(links(slots = 1))
        var n = 0
        val vm = SharingViewModel(api) { "key-${n++}" }
        assertTrue(vm.state.value.canInvite)
        vm.setEmail("  ed@example.org ")
        vm.sendRequest()
        assertEquals(listOf("ed@example.org", "key-0"), api.calls("request").single().args)
        assertEquals("", vm.state.value.email)
    }

    @Test
    fun `a weight switch sends only the weight category`() {
        val api = FakeLinksApi(links())
        val vm = SharingViewModel(api)
        vm.toggleShare(7, ShareCategory.Weight, true)

        val call = api.calls("update").single()
        assertEquals(7L, call.args[0])
        assertEquals(LinkPatch(sharesToThem = Optional.Value(SharesPatch(weight = Optional.Value(true)))), call.args[1])
    }

    @Test
    fun `a failed switch reverts and toasts`() = runTest {
        val api = FakeLinksApi(links())
        val vm = SharingViewModel(api)
        val notices = mutableListOf<Notice>()
        val job = backgroundScope.launchCollect(vm, notices)
        api.failNext(ApiException(500, null, "boom"))
        vm.toggleShare(7, ShareCategory.Weight, true)
        assertFalse(vm.state.value.links.data.single().sharesToThem.weight)
        assertEquals("boom", notices.single().text)
        job.cancel()
    }

    @Test
    fun `accept uses accept, decline and cancel both dismiss`() {
        val api = FakeLinksApi(links())
        val keys = mutableListOf<String>()
        val vm = SharingViewModel(api) { "k${keys.size}".also { keys += it } }
        vm.accept(31)
        vm.decline(31)
        vm.cancel(32)
        assertEquals(listOf(31L, "k0"), api.calls("accept").single().args)
        assertEquals(listOf(listOf<Any?>(31L), listOf<Any?>(32L)), api.calls("dismiss").map { it.args })
        assertTrue(api.calls("remove").isEmpty())
    }

    @Test
    fun `the label saves alone, and a blank label clears it`() {
        val api = FakeLinksApi(links())
        val vm = SharingViewModel(api)
        vm.startEdit(bo)
        vm.setLabelDraft(" Bo ")
        vm.saveLabel()
        api.links = links().copy(data = listOf(bo.copy(label = "Bo")))
        vm.retry() // the refetch an event would trigger
        vm.startEdit(vm.state.value.links.data.single())
        vm.setLabelDraft("   ")
        vm.saveLabel()
        assertEquals(
            listOf(LinkPatch(label = Optional.Value("Bo")), LinkPatch(label = Optional.Value<String>(null))),
            api.calls("update").map { it.args[1] },
        )
    }

    @Test
    fun `unlink waits for the confirmation`() {
        val api = FakeLinksApi(links())
        val vm = SharingViewModel(api)
        vm.askUnlink(bo)
        assertTrue(api.calls("remove").isEmpty())
        vm.confirmUnlink()
        assertEquals(listOf<Any?>(7L), api.calls("remove").single().args)
        assertEquals(null, vm.state.value.confirmUnlink)
    }

    @Test
    fun `link events refetch, other events do not`() = runTest {
        val api = FakeLinksApi(links())
        val events = FakeEventsApi()
        val vm = SharingViewModel(api)
        vm.watch(events.flow)
        val before = api.calls("links").size
        events.flow.emit(ServerEvent("entry-change", 7))
        assertEquals(before, api.calls("links").size)
        api.links = Links()
        events.flow.emit(ServerEvent("link-shares-change", 7))
        assertNotEquals(before, api.calls("links").size)
        assertTrue(vm.state.value.links.data.isEmpty())
    }

    // Stale-data bug: a link change made while the app was in the background arrives as no event.
    @Test
    fun `a resync refetches the links`() = runTest {
        val api = FakeLinksApi(links())
        val events = FakeEventsApi()
        val vm = SharingViewModel(api)
        vm.watch(events.flow)
        val before = api.calls("links").size
        api.links = Links()
        events.flow.emit(ServerEvent.Resync)
        assertEquals(before + 1, api.calls("links").size)
        assertTrue(vm.state.value.links.data.isEmpty())
    }

    // Round 2: the ViewModel now outlives an activity recreation and is asked to watch the same session flow again.
    @Test
    fun `watching the same flow twice refetches once per event`() = runTest {
        val api = FakeLinksApi(links())
        val events = FakeEventsApi()
        val vm = SharingViewModel(api)
        vm.watch(events.flow)
        vm.watch(events.flow)
        val before = api.calls("links").size
        events.flow.emit(ServerEvent("link-change", 7))
        assertEquals(before + 1, api.calls("links").size)
    }

    private fun CoroutineScope.launchCollect(vm: SharingViewModel, into: MutableList<Notice>) =
        launch(Dispatchers.Main) { vm.notices.collect { into += it } }
}
