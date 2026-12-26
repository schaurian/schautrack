package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.http.asTransport
import kotlinx.coroutines.test.runTest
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
import to.schauer.schautrack.data.Fixtures.entry
import to.schauer.schautrack.data.Fixtures.json
import to.schauer.schautrack.data.InvalidParam
import to.schauer.schautrack.data.NetworkMessage
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.MacroPatch
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.Schedule
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.SharesPatch
import to.schauer.schautrack.data.text
import kotlinx.datetime.LocalDate
import java.util.concurrent.TimeUnit

class V1ClientsTest {
    private val server = MockWebServer()
    private var unauthorized = 0
    private lateinit var http: V1Http

    @Before
    fun setUp() {
        server.start()
        // A short read timeout so a delayed response is a timeout within the test.
        val client = OkHttpClient.Builder().readTimeout(300, TimeUnit.MILLISECONDS).build()
        http = V1Http(server.url("/").toString(), "stk_secret", client.asTransport()) { unauthorized++ }
    }

    @After
    fun tearDown() = server.close()

    private fun timeout(): MockResponse = MockResponse.Builder().headersDelay(2, TimeUnit.SECONDS).body("{}").build()

    private val day = LocalDate.parse("2026-12-06")

    private val savedFoodEntry = entry(9, 250, name = "Soup")

    // Test 7 (M-A2-3): the key is sent, and the retry after a timeout carries the SAME key.
    @Test
    fun `track sends the Idempotency-Key and reuses it on the retry after a timeout`() = runTest {
        server.enqueue(timeout())
        server.enqueue(json(savedFoodEntry, 201))

        val e = FoodsClient(http).track(5, day, "key-track-1")

        assertEquals(9L, e.id)
        val first = server.takeRequest()
        val retry = server.takeRequest()
        assertEquals("/api/v1/saved-foods/5/track", first.url.encodedPath)
        assertEquals("key-track-1", first.headers["Idempotency-Key"])
        assertEquals("key-track-1", retry.headers["Idempotency-Key"])
        assertEquals("""{"date":"2026-12-06","quantity":1}""", retry.text())
    }

    @Test
    fun `create entry sends the Idempotency-Key and reuses it on the retry after a timeout`() = runTest {
        server.enqueue(timeout())
        server.enqueue(json(entry(11, 300), 201))

        EntriesClient(http).create(EntryCreate(calories = Optional.Value(300), name = Optional.Value("Oats")), "key-entry-1")

        val first = server.takeRequest()
        val retry = server.takeRequest()
        assertEquals("key-entry-1", first.headers["Idempotency-Key"])
        assertEquals("key-entry-1", retry.headers["Idempotency-Key"])
        assertEquals("""{"calories":300,"name":"Oats"}""", retry.text())
    }

    // Review round 1: an unreachable server reads as the web's offline line, never OkHttp's own text.
    @Test
    fun `an unreachable server is the offline message, not the transport error`() = runTest {
        server.close()
        try {
            EntriesClient(http).list(day, null)
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(0, e.status)
            assertEquals(NetworkMessage.text, e.message)
        }
    }

    @Test
    fun `a PATCH without a key is not retried after a timeout`() = runTest {
        server.enqueue(timeout())
        try {
            MeClient(http).patch(MePatch(goals = MacroPatch(protein = Optional.Value(160))))
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(0, e.status)
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `problem documents map to status, type, detail and invalid params, 401 reports unauthorized`() = runTest {
        server.enqueue(
            MockResponse.Builder().code(422).addHeader("Content-Type", "application/problem+json").body(
                """{"type":"https://schautrack.com/problems/validation-failed","title":"Validation failed","status":422,
                "detail":"Bad goal.","invalid_params":[{"name":"goal_threshold","reason":"must be between 0 and 99"}]}""",
            ).build(),
        )
        try {
            MeClient(http).patch(MePatch(goalThreshold = Optional.Value(100)))
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(422, e.status)
            assertEquals("validation-failed", e.problem)
            assertEquals("Bad goal.", e.message)
            assertEquals(listOf(InvalidParam("goal_threshold", "must be between 0 and 99")), e.invalidParams)
        }

        server.enqueue(Fixtures.problem(401, "unauthorized", "Unauthorized", "Token revoked."))
        try {
            MeClient(http).me()
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(401, e.status)
        }
        assertEquals(1, unauthorized)
    }

    @Test
    fun `days sends from, to and user and decodes statuses`() = runTest {
        server.enqueue(
            json(
                """{"data":[{"date":"2026-11-02","calories":2300,"macros":{"protein":0,"carbs":0,"fat":0,"fiber":0,"sugar":0},
                "entry_count":2,"status":"over_threshold","reason":{"metric":"calories","total":2300,"goal":2000,"mode":"limit"}}],
                "goal":2000,"threshold":10}""",
            ),
        )
        val d = DaysClient(http).days(LocalDate.parse("2026-11-01"), LocalDate.parse("2026-11-03"), user = 8)
        val url = server.takeRequest().url
        assertEquals("/api/v1/days", url.encodedPath)
        assertEquals("2026-11-01", url.queryParameter("from"))
        assertEquals("2026-11-03", url.queryParameter("to"))
        assertEquals("8", url.queryParameter("user"))
        assertEquals("over_threshold", d.data.single().status)
        assertEquals("calories", d.data.single().reason?.metric)
        assertEquals(2000, d.goal)
    }

    @Test
    fun `weight put leaves body fat out when absent and sends null to clear`() = runTest {
        val w = """{"date":"2026-12-06","weight":72.5,"unit":"kg","body_fat":null,"created_at":"x","updated_at":"x"}"""
        server.enqueue(json(w))
        server.enqueue(json(w))
        WeightClient(http).put(day, 72.5)
        WeightClient(http).put(day, 72.5, Optional.Value(null))
        assertEquals("""{"weight":72.5}""", server.takeRequest().text())
        val clear = server.takeRequest()
        assertEquals("PUT", clear.method)
        assertEquals("/api/v1/weight/2026-12-06", clear.url.encodedPath)
        assertEquals("""{"weight":72.5,"body_fat":null}""", clear.text())
    }

    @Test
    fun `plan goal is sent unconverted and applyBudget returns the written budget`() = runTest {
        server.enqueue(json("""{"unit":"lb","metrics":{"complete":false},"series":[],"warnings":[],"disclaimer":""}"""))
        server.enqueue(json("""{"budget":1850}"""))
        val plan = PlanClient(http).putGoal(PlanGoalInput(165.0, "rate", ratePerWeek = Optional.Value(1.0)))
        val budget = PlanClient(http).applyBudget("key-budget")
        assertEquals("lb", plan.unit)
        assertEquals("""{"target_weight":165.0,"pace_mode":"rate","rate_per_week":1.0}""", server.takeRequest().text())
        assertEquals("key-budget", server.takeRequest().headers["Idempotency-Key"])
        assertEquals(1850, budget.budget)
    }

    @Test
    fun `link writes hit the parity routes with only the changed share`() = runTest {
        server.enqueue(json("""{"user_id":8,"email":"b@x.org","label":null,"timezone":"UTC","shares_with_me":{},"shares_to_them":{"weight":true}}"""))
        server.enqueue(MockResponse.Builder().code(204).build())
        val links = LinksClient(http)
        val l = links.update(8, LinkPatch(sharesToThem = Optional.Value(SharesPatch(weight = Optional.Value(true)))))
        links.dismiss(3)
        val patch = server.takeRequest()
        assertEquals("PATCH", patch.method)
        assertEquals("/api/v1/links/8", patch.url.encodedPath)
        assertEquals("""{"shares_to_them":{"weight":true}}""", patch.text())
        assertEquals(true, l.sharesToThem.weight)
        val del = server.takeRequest()
        assertEquals("DELETE", del.method)
        assertEquals("/api/v1/link-requests/3", del.url.encodedPath)
    }

    @Test
    fun `barcode and estimate are read leniently`() = runTest {
        server.enqueue(
            json(
                """{"ok":true,"name":"Oat drink","caloriesPer100g":46,"macrosPer100g":{"protein":1,"carbs":6.5},
                "servingSize":"250 ml","servingQuantity":"250"}""",
            ),
        )
        server.enqueue(json("""{"food":"Soup","calories":320.4,"confidence":"high","macros":{"protein":12,"fat":"8"}}"""))
        val foods = FoodsClient(http)
        val b = foods.barcode("4000000000000")
        val e = foods.estimate("data:image/jpeg;base64,AA==", " bowl ", "key-est")
        assertEquals("Oat drink", b.name)
        assertEquals(46.0, b.caloriesPer100g)
        assertEquals(mapOf(Metric.Protein to 1.0, Metric.Carbs to 6.5), b.macrosPer100g)
        assertEquals(250.0, b.servingQuantity)
        assertNull(b.note)
        assertEquals(320, e.calories)
        assertEquals(mapOf(Metric.Protein to 12, Metric.Fat to 8), e.macros)
        server.takeRequest()
        val est = server.takeRequest()
        assertEquals("key-est", est.headers["Idempotency-Key"])
        assertEquals("""{"image":"data:image/jpeg;base64,AA==","context":"bowl"}""", est.text())
    }

    // A description goes without any image part: an `image` key would make the server read the text as a photo hint.
    @Test
    fun `a description is sent as context alone and its items are read unrounded`() = runTest {
        server.enqueue(
            json(
                """{"food":"Eggs on toast","calories":255,"confidence":"medium","macros":{"protein":16,"fat":12},
                "items":[{"name":"Eggs","grams":100,"calories":155,"macros":{"protein":13,"fat":11}},
                {"name":"","grams":5,"calories":900,"macros":{}},
                {"name":"Rye toast","grams":40,"calories":100,"macros":{"protein":3.4,"fat":1.2}}]}""",
            ),
        )
        val e = FoodsClient(http).describe("  two eggs, rye toast \n", "key-desc")
        val req = server.takeRequest()
        assertEquals("/api/v1/ai/estimate", req.url.encodedPath)
        assertEquals("key-desc", req.headers["Idempotency-Key"])
        assertEquals("""{"context":"two eggs, rye toast"}""", req.text())
        assertEquals(listOf("Eggs", "Rye toast"), e.items.map { it.name })
        assertEquals(40.0, e.items[1].grams, 0.0)
        assertEquals(mapOf(Metric.Protein to 3.4, Metric.Fat to 1.2), e.items[1].macros)
        assertEquals(255, e.calories)
    }

    // service.ValidateSchedule accepts `daily` and `weekdays` (ISO 1..7) only.
    @Test
    fun `todo schedules are sent as the server's validator reads them`() = runTest {
        val todo = """{"id":1,"name":"Walk","schedule":{"type":"daily"},"time_of_day":null,"sort_order":0,"created_at":"x"}"""
        server.enqueue(json(todo, 201))
        server.enqueue(json(todo, 201))
        val todos = TodosClient(http)
        todos.create(TodoInput("Walk", Schedule.Daily), "key-t1")
        todos.create(TodoInput("Gym", Schedule.weekdays(listOf(5, 1, 3, 1)), timeOfDay = Optional.Value("07:30")), "key-t2")
        assertEquals("""{"name":"Walk","schedule":{"type":"daily"}}""", server.takeRequest().text())
        assertEquals(
            """{"name":"Gym","schedule":{"type":"weekdays","days":[1,3,5]},"time_of_day":"07:30"}""",
            server.takeRequest().text(),
        )
    }
}
