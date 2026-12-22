package to.schauer.schautrack.data.api

import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDate
import to.schauer.schautrack.data.http.KtorTransport
import to.schauer.schautrack.data.http.Timeouts
import to.schauer.schautrack.data.http.V1Http
import kotlin.test.Test
import kotlin.test.assertEquals

/** Sweep APP-9: Today asks for the viewed day's reading by date, not for the newest 120. */
class WeightClientTest {
    @Test
    fun aBoundedListAsksTheServerForReadingsUpToThatDay() = runTest {
        val asked = mutableListOf<String>()
        val engine = MockEngine { request ->
            asked += request.url.encodedQuery
            respond("""{"data":[],"has_more":false}""", HttpStatusCode.OK, headersOf("Content-Type", "application/json"))
        }
        val client = WeightClient(V1Http("https://st.test", "stk_t", KtorTransport(engine, Timeouts.DEFAULT_READ_MS)))

        client.list(user = 7L, limit = 2, to = LocalDate.parse("2026-06-01"))

        assertEquals(listOf("limit=2&user=7&to=2026-06-01"), asked)
    }
}
