package to.schauer.schautrack.data.http

import to.schauer.schautrack.data.http.asTransport
import kotlinx.coroutines.test.runTest
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Fixtures.json

class SessionHttpTest {
    private val server = MockWebServer()
    private val persisted = mutableListOf<String?>()
    private lateinit var http: SessionHttp

    @Before
    fun setUp() {
        server.start()
        val base = server.url("/")
        http = SessionHttp(base.toString(), OkHttpClient().asTransport(), SessionCookieJar(base.toString(), "schautrack.sid=s1") { persisted += it })
    }

    @After
    fun tearDown() = server.close()

    private fun csrf(token: String) = json("""{"token":"$token"}""")

    // Test 2 (M-A2-2): a stale CSRF token is refetched ONCE and the retry carries
    // the NEW token; the cookie is kept (a signed-in session must survive).
    @Test
    fun `403 invalid CSRF refetches the token once and retries with the new one`() = runTest {
        server.enqueue(csrf("old"))
        server.enqueue(json("""{"error":"Invalid CSRF token"}""", 403))
        server.enqueue(csrf("new"))
        server.enqueue(json("""{"ok":true}"""))

        http.postJson("settings/email/cancel")

        assertEquals("/api/csrf", server.takeRequest().url.encodedPath)
        val first = server.takeRequest()
        assertEquals("old", first.headers["X-CSRF-Token"])
        assertEquals("/api/csrf", server.takeRequest().url.encodedPath)
        val retry = server.takeRequest()
        assertEquals("/settings/email/cancel", retry.url.encodedPath)
        assertEquals("new", retry.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=s1", retry.headers["Cookie"])
    }

    @Test
    fun `a second CSRF 403 surfaces as ApiException instead of looping`() = runTest {
        server.enqueue(csrf("old"))
        server.enqueue(json("""{"error":"Invalid CSRF token"}""", 403))
        server.enqueue(csrf("new"))
        server.enqueue(json("""{"error":"Invalid CSRF token"}""", 403))

        try {
            http.postJson("settings/email/cancel")
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(403, e.status)
            assertEquals("Invalid CSRF token", e.message)
        }
        assertEquals(4, server.requestCount)
    }

    // Test 3
    @Test
    fun `403 step-up body becomes StepUpRequired with the methods and TOTP flag`() = runTest {
        server.enqueue(csrf("t"))
        server.enqueue(
            json("""{"error":"step_up_required","requireStepUp":true,"methods":["password","passkey"],"totpRequired":true}""", 403),
        )
        try {
            http.postJson("settings/password", """{"new_password":"x","confirm_password":"x"}""")
            fail("expected StepUpRequired")
        } catch (e: StepUpRequired) {
            assertEquals(setOf(StepUpMethod.Password, StepUpMethod.Passkey), e.methods)
            assertTrue(e.totpRequired)
        }
        // No CSRF retry for a step-up 403.
        assertEquals(2, server.requestCount)
    }

    // Test 4
    @Test
    fun `a redirect to login is SessionExpired and is not followed`() = runTest {
        server.enqueue(MockResponse.Builder().code(302).addHeader("Location", "/login?next=/settings").build())
        try {
            http.getJson("api/settings")
            fail("expected SessionExpired")
        } catch (_: SessionExpired) {
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `401 is SessionExpired, except a wrong password on step-up`() = runTest {
        server.enqueue(json("""{"error":"Authentication required"}""", 401))
        try {
            http.getJson("api/settings")
            fail("expected SessionExpired")
        } catch (_: SessionExpired) {
        }

        server.enqueue(csrf("t"))
        server.enqueue(json("""{"ok":false,"error":"Incorrect password."}""", 401))
        try {
            http.postJson("api/auth/step-up", """{"password":"bad"}""")
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertTrue(e !is SessionExpired)
            assertEquals("Incorrect password.", e.message)
        }

        server.enqueue(json("""{"ok":false,"error":"Too many failed attempts. Please log in again.","lockout":true}""", 401))
        try {
            http.postJson("api/auth/step-up", """{"password":"bad"}""")
            fail("expected SessionExpired")
        } catch (_: SessionExpired) {
        }
    }

    // Sweep APP-7: a session that died under the step-up sheet showed "That didn't match" forever.
    @Test
    fun `a step-up 401 for a missing session is SessionExpired, not a wrong password`() = runTest {
        server.enqueue(csrf("t")) // fetched once, then reused
        for (text in listOf("Authentication required", "Not authenticated")) {
            server.enqueue(json("""{"error":"$text"}""", 401))
            try {
                http.postJson("api/auth/step-up", """{"password":"right"}""")
                fail("expected SessionExpired for $text")
            } catch (_: SessionExpired) {
            }
        }
    }

    @Test
    fun `ok false on a 200 is an ApiException with the server's text`() = runTest {
        server.enqueue(csrf("t"))
        server.enqueue(json("""{"ok":false,"error":"Passwords do not match."}"""))
        try {
            http.postJson("settings/password", "{}")
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals("Passwords do not match.", e.message)
        }
    }

    // Test 5
    @Test
    fun `a rotated session cookie is persisted and sent next`() = runTest {
        server.enqueue(json("""{"user":{}}""", 200, "Set-Cookie" to "schautrack.sid=s2; Path=/; HttpOnly"))
        server.enqueue(json("""{"user":{}}"""))

        http.getJson("api/settings")
        http.getJson("api/settings")

        assertEquals(listOf<String?>("schautrack.sid=s2"), persisted)
        assertEquals("schautrack.sid=s1", server.takeRequest().headers["Cookie"])
        assertEquals("schautrack.sid=s2", server.takeRequest().headers["Cookie"])
        assertEquals("schautrack.sid=s2", http.cookies.sessionCookie())
    }

    @Test
    fun `an unchanged session cookie is not re-persisted, a cleared one is`() = runTest {
        server.enqueue(json("{}", 200, "Set-Cookie" to "schautrack.sid=s1; Path=/"))
        server.enqueue(json("{}", 200, "Set-Cookie" to "schautrack.sid=; Path=/; Max-Age=0"))
        http.getJson("api/me")
        http.getJson("api/me")
        assertEquals(listOf<String?>(null), persisted)
    }
}
