package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.http.asTransport
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Fixtures
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.ServerEvent

class EventsClientTest {
    private val server = MockWebServer()
    private val sleeps = mutableListOf<Long>()
    private lateinit var events: EventsClient

    @Before
    fun setUp() {
        server.start()
        val http = V1Http(server.url("/").toString(), "stk_secret", OkHttpClient().asTransport())
        events = EventsClient(http, sleep = { sleeps += it })
    }

    @After
    fun tearDown() = server.close()

    private fun stream(body: String) =
        MockResponse.Builder().addHeader("Content-Type", "text/event-stream").body(body).build()

    // Test 6 (M-A2-5): event name + sourceUserId parsed, ping dropped.
    @Test
    fun `parses entry-change with its source user and ignores ping`() = runBlocking {
        server.enqueue(
            stream("event: ready\ndata: {}\n\nevent: ping\ndata: {}\n\nevent: entry-change\ndata: {\"sourceUserId\":7,\"at\":1}\n\n"),
        )
        val got = withTimeout(5_000) { events.events().take(2).toList() }
        assertEquals(listOf(ServerEvent("ready", null), ServerEvent("entry-change", 7)), got)
        val req = server.takeRequest()
        assertEquals("/api/v1/events", req.url.encodedPath)
        assertEquals("Bearer stk_secret", req.headers["Authorization"])
    }

    @Test
    fun `a dropped stream reconnects after the backoff`() = runBlocking {
        server.enqueue(stream("event: todo-change\ndata: {\"sourceUserId\":7}\n\n"))
        server.enqueue(MockResponse.Builder().code(503).build())
        server.enqueue(stream("event: note-change\ndata: {\"sourceUserId\":8}\n\n"))
        val got = withTimeout(5_000) { events.events().take(2).toList() }
        assertEquals(listOf(ServerEvent("todo-change", 7), ServerEvent("note-change", 8)), got)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
    }

    // Round-2 finding 6: the server's `ready` starts the backoff over, so a later drop waits 1 s again, not 5 s.
    @Test
    fun `ready resets the backoff`() = runBlocking {
        server.enqueue(MockResponse.Builder().code(503).build())
        server.enqueue(MockResponse.Builder().code(503).build())
        server.enqueue(stream("event: ready\ndata: {}\n\nevent: todo-change\ndata: {\"sourceUserId\":7}\n\n"))
        server.enqueue(stream("event: note-change\ndata: {\"sourceUserId\":8}\n\n"))
        val got = withTimeout(5_000) { events.events().take(3).toList() }
        assertEquals(listOf(ServerEvent("ready", null), ServerEvent("todo-change", 7), ServerEvent("note-change", 8)), got)
        assertEquals(listOf(1_000L, 2_000L, 1_000L), sleeps)
    }

    @Test
    fun `a 401 ends the flow instead of reconnecting`() = runBlocking {
        server.enqueue(Fixtures.problem(401, "unauthorized", "Unauthorized", "Token revoked."))
        try {
            withTimeout(5_000) { events.events().toList() }
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(401, e.status)
        }
        assertEquals(emptyList<Long>(), sleeps)
    }

    @Test
    fun `parse tolerates a missing or odd payload`() {
        assertNull(EventsClient.parse("ping", "{}"))
        assertEquals(ServerEvent("settings-change", null), EventsClient.parse("settings-change", "not json"))
        assertEquals(ServerEvent("message", 3), EventsClient.parse(null, """{"sourceUserId":3}"""))
    }
}
