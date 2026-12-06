package to.schauer.schautrack.data

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.Fixtures.entry
import to.schauer.schautrack.data.Fixtures.json

class ApiClientTest {
    private val server = MockWebServer()
    private lateinit var api: ApiClient

    @Before
    fun setUp() {
        server.start()
        api = ApiClient(server.url("/").toString(), "stk_secret", OkHttpClient())
    }

    @After
    fun tearDown() = server.close()

    @Test
    fun `me decodes the account and sends the bearer token`() = runTest {
        server.enqueue(json(Fixtures.me()))
        val me = api.me()
        assertEquals("ana@example.org", me.user.email)
        assertEquals(2000, me.user.dailyGoal)
        assertEquals("2026-12-06", me.server.today)
        assertTrue(me.server.features.aiEstimate)
        assertEquals(42L, me.token.id)
        val req = server.takeRequest()
        assertEquals("/api/v1/me", req.url.encodedPath)
        assertEquals("Bearer stk_secret", req.headers["Authorization"])
    }

    @Test
    fun `entriesForDay follows every page so the day total is complete`() = runTest {
        server.enqueue(json("""{"data":[${entry(3, 300)},${entry(2, 200)}],"has_more":true,"next_cursor":"c1"}"""))
        server.enqueue(json("""{"data":[${entry(1, 100)}],"has_more":false,"next_cursor":null}"""))

        val entries = api.entriesForDay("2026-12-06", user = 9)

        assertEquals(listOf(3L, 2L, 1L), entries.map { it.id })
        val first = server.takeRequest().url
        assertEquals("2026-12-06", first.queryParameter("date"))
        assertEquals("9", first.queryParameter("user"))
        assertNull(first.queryParameter("cursor"))
        assertEquals("c1", server.takeRequest().url.queryParameter("cursor"))
    }

    @Test
    fun `createEntry sends the idempotency key and the body as given`() = runTest {
        server.enqueue(json(entry(5, 250), code = 201))
        val body = buildJsonObject { put("calories", JsonPrimitive(250)); put("date", JsonPrimitive("2026-12-06")) }

        val created = api.createEntry(body, "key-123")

        assertEquals(5L, created.id)
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("key-123", req.headers["Idempotency-Key"])
        assertEquals(body, ApiJson.parseToJsonElement(req.text()).jsonObject)
    }

    @Test
    fun `a problem document becomes an ApiException carrying detail and type`() = runTest {
        server.enqueue(Fixtures.problem(422, "validation-failed", "Validation failed", "One or more macro values are out of range."))
        try {
            api.updateEntry(1, buildJsonObject { put("protein_g", JsonPrimitive(5000)) })
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(422, e.status)
            assertEquals("One or more macro values are out of range.", e.message)
            assertEquals("https://schautrack.com/problems/validation-failed", e.problemType)
            assertFalse(e.isUnauthorized)
        }
    }

    @Test
    fun `401 is reported as unauthorized`() = runTest {
        server.enqueue(Fixtures.problem(401, "unauthorized", "Unauthorized", "The token is revoked."))
        try {
            api.links()
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertTrue(e.isUnauthorized)
        }
    }

    @Test
    fun `putWeight PUTs the reading to the day`() = runTest {
        server.enqueue(json("""{"date":"2026-12-06","weight":72.4,"unit":"kg","body_fat":null,"created_at":"x","updated_at":"x"}""", code = 201))
        val w = api.putWeight("2026-12-06", 72.4)
        assertEquals(72.4, w.weight, 0.0)
        val req = server.takeRequest()
        assertEquals("PUT", req.method)
        assertEquals("/api/v1/weight/2026-12-06", req.url.encodedPath)
        assertEquals("""{"weight":72.4}""", req.text())
    }

    @Test
    fun `estimate is read leniently and sends no idempotency key`() = runTest {
        server.enqueue(json("""{"ok":true,"calories":512,"food":"Pasta","confidence":"medium","macros":{"protein":21.6,"carbs":70,"fat":14}}"""))
        val est = api.estimate("data:image/jpeg;base64,AAAA", " big bowl ")
        assertEquals("Pasta", est.food)
        assertEquals(512, est.calories)
        assertEquals(mapOf(MacroKind.Protein to 22, MacroKind.Carbs to 70, MacroKind.Fat to 14), est.macros)
        val req = server.takeRequest()
        assertNull(req.headers["Idempotency-Key"])
        val sent = ApiJson.parseToJsonElement(req.text()).jsonObject
        assertEquals(JsonPrimitive("big bowl"), sent["context"])
    }

    @Test
    fun `estimate without macros yields an empty macro map`() {
        val est = ApiClient.parseEstimate(ApiJson.parseToJsonElement("""{"ok":true,"calories":"300","food":"","macros":null}""").jsonObject)
        assertEquals(300, est.calories)
        assertNull(est.food)
        assertTrue(est.macros.isEmpty())
    }
}
