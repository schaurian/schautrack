package to.schauer.schautrack.data.http

import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.EntriesClient
import to.schauer.schautrack.data.api.MeClient
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.Optional
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class V1HttpRobustnessTest {
    private fun http(vararg replies: () -> Pair<HttpStatusCode, String>): Pair<V1Http, () -> Int> {
        var n = 0
        val engine = MockEngine {
            val (status, body) = replies[minOf(n++, replies.size - 1)]()
            respond(body, status, headersOf("Content-Type", if (body.startsWith("<")) "text/html" else "application/json"))
        }
        return V1Http("https://st.test", "stk_t", KtorTransport(engine, Timeouts.DEFAULT_READ_MS)) to { n }
    }

    // Sweep APP-8: a proxy's 200 page (or an empty 200) threw a SerializationException no screen caught.
    @Test
    fun aSuccessThatIsNoApiAnswerIsAnApiExceptionNotACrash() = runTest {
        for (body in listOf("<html><body>Sign in to the portal</body></html>", "")) {
            val (http, _) = http({ HttpStatusCode.OK to body })
            val e = assertFailsWith<ApiException>(body) { MeClient(http).me() }
            assertEquals(V1Http.NOT_THIS_API, e.message)
        }
    }

    // Sweep APP-17: the keyed retry went out at once and met the first request still running (409).
    @Test
    fun aKeyedRetryPausesAndWaitsOutStillInProgress() = runTest {
        val (http, count) = http(
            { throw IOException("connection reset") },
            { HttpStatusCode.Conflict to """{"status":409,"detail":"A request with this Idempotency-Key is still in progress. Retry shortly."}""" },
            { HttpStatusCode.Created to """{"id":5,"date":"2026-12-22","calories":100}""" },
        )
        val entry = EntriesClient(http).create(EntryCreate(calories = Optional.Value(100)), "key-1")
        assertEquals(5L, entry.id)
        assertEquals(3, count())
        assertTrue(currentTime >= 2 * V1Http.RETRY_DELAY_MS, "retried after $currentTime ms")
    }

    @Test
    fun anotherConflictIsNotRetried() = runTest {
        val (http, count) = http({ HttpStatusCode.Conflict to """{"status":409,"detail":"This Idempotency-Key was already used for a different request. Use a new key."}""" })
        assertFailsWith<ApiException> { EntriesClient(http).create(EntryCreate(calories = Optional.Value(100)), "key-1") }
        assertEquals(1, count())
    }
}
