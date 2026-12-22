package to.schauer.schautrack.data.http

import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import to.schauer.schautrack.data.api.FoodsClient
import to.schauer.schautrack.data.api.MeClient
import to.schauer.schautrack.data.http.HttpUrl.Companion.toHttpUrl
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Sweep finding: one 90 s read timeout on every call (for the AI estimate's sake), and a keyed
 * save retried once, kept Track spinning up to 180 s against a hung server. Each call now
 * carries its own limit: 20 s, and 90 s only where the work is slow (on Android and iOS alike,
 * since both go through KtorTransport).
 */
class TimeoutsTest {
    /** The socket timeout Ktor was asked for, by request path. */
    private val asked = mutableMapOf<String, Long?>()
    private val engine = MockEngine { request ->
        asked[request.url.encodedPath] = request.getCapabilityOrNull(HttpTimeoutCapability)?.socketTimeoutMillis
        respond("{}", HttpStatusCode.OK, headersOf("Content-Type", "application/json"))
    }
    private val transport = KtorTransport(engine, Timeouts.DEFAULT_READ_MS)

    @Test
    fun theAppsTransportDefaultsToTheShortLimit() {
        assertEquals(20_000L, Timeouts.DEFAULT_READ_MS)
        assertEquals(Timeouts.DEFAULT_READ_MS, (platformTransport() as KtorTransport).defaultReadTimeoutMs)
    }

    @Test
    fun aCallWithoutItsOwnLimitWaitsTheShortDefault() = runTest {
        transport.execute(HttpCall("GET", "https://st.test/api/v1/me".toHttpUrl()))
        assertEquals(Timeouts.DEFAULT_READ_MS, asked["/api/v1/me"])
    }

    @Test
    fun aCallWithItsOwnLimitGetsIt() = runTest {
        transport.execute(HttpCall("POST", "https://st.test/x".toHttpUrl(), readTimeoutMs = 90_000))
        assertEquals(90_000L, asked["/x"])
    }

    @Test
    fun onlyTheAiEstimateWaitsLongAmongV1Calls() = runTest {
        val http = V1Http("https://st.test", "stk_t", transport)
        runCatching { FoodsClient(http).estimate("data:image/jpeg;base64,AA==", null, "key-1") }
        runCatching { MeClient(http).me() }
        assertEquals(Timeouts.LONG_READ_MS, asked["/api/v1/ai/estimate"])
        assertEquals(Timeouts.DEFAULT_READ_MS, asked["/api/v1/me"])
    }
}
