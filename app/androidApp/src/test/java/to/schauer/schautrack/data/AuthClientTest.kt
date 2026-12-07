package to.schauer.schautrack.data

import to.schauer.schautrack.data.http.asTransport
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.Fixtures.json

class AuthClientTest {
    private val server = MockWebServer()
    private lateinit var auth: AuthClient

    @Before
    fun setUp() {
        server.start()
        auth = AuthClient(server.url("/").toString(), OkHttpClient().asTransport())
    }

    @After
    fun tearDown() = server.close()

    private val csrf = json("""{"token":"csrf-abc"}""", 200, "Set-Cookie" to "schautrack.sid=anon1; Path=/; HttpOnly")
    private val catalogue = """{"ok":true,"tokens":[],"max":20,"scopes":[
        {"scope":"entries:read","description":"x"},{"scope":"entries:write","description":"x"},
        {"scope":"weight:write","description":"x"},{"scope":"settings:write","description":"x"},
        {"scope":"links:read","description":"x"}]}"""

    @Test
    fun `password login then mint sends CSRF and the session cookie and requests only offered scopes`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":true}""", 200, "Set-Cookie" to "schautrack.sid=authed2; Path=/; HttpOnly"))
        server.enqueue(json(catalogue))
        server.enqueue(json("""{"ok":true,"token":"stk_new","record":{"id":42,"name":"Android app","prefix":"stk_new","scopes":[],"expires_at":null,"created_at":"x"}}"""))

        assertEquals(LoginStep.SignedIn, auth.login(" ana@example.org ", "pw", null))
        val minted = auth.mintToken("Android app")

        assertEquals(MintedToken("stk_new", 42), minted)
        assertEquals("schautrack.sid=authed2", auth.sessionCookie())

        assertEquals("/api/csrf", server.takeRequest().url.encodedPath)
        val login = server.takeRequest()
        assertEquals("/api/auth/login", login.url.encodedPath)
        assertEquals("csrf-abc", login.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=anon1", login.headers["Cookie"])
        val loginBody = ApiJson.parseToJsonElement(login.text()).jsonObject
        assertEquals(JsonPrimitive("ana@example.org"), loginBody["email"])
        assertTrue("captcha" !in loginBody)

        assertEquals("schautrack.sid=authed2", server.takeRequest().headers["Cookie"]) // GET /api/tokens
        val mint = server.takeRequest()
        assertEquals("/api/tokens", mint.url.encodedPath)
        assertEquals("csrf-abc", mint.headers["X-CSRF-Token"])
        val body = ApiJson.parseToJsonElement(mint.text()).jsonObject
        // ai:estimate is not offered by this server, so it must not be requested (400 otherwise).
        // links:write is not offered either (a pre-parity server), so links:read stands in for it.
        assertEquals(
            JsonArray(listOf("entries:write", "weight:write", "links:read", "settings:write").map { JsonPrimitive(it) }),
            body["scopes"],
        )
        assertEquals(JsonPrimitive(TOKEN_EXPIRY_DAYS), body["expires_in_days"])
    }

    @Test
    fun `wrong password with captcha required asks the plain-text question`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":false,"error":"Invalid credentials.","captchaSvg":"<svg/>","captchaQuestion":"What is two plus five?","requireCaptcha":true}""", 401))

        val step = auth.login("a@b.c", "bad", null)

        assertEquals(LoginStep.NeedCaptcha("What is two plus five?", "Invalid credentials."), step)
    }

    @Test
    fun `captcha answer is sent with the credentials`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":true}"""))
        auth.login("a@b.c", "pw", "7")
        server.takeRequest()
        assertEquals(JsonPrimitive("7"), ApiJson.parseToJsonElement(server.takeRequest().text()).jsonObject["captcha"])
    }

    @Test
    fun `2FA account goes to the code step and a wrong code stays there`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":true,"requireToken":true,"canReset2fa":true}"""))
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":false,"error":"Invalid 2FA code."}""", 401))
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":true}"""))

        assertEquals(LoginStep.NeedTotp(null), auth.login("a@b.c", "pw", null))
        assertEquals(LoginStep.NeedTotp("Invalid 2FA code."), auth.submitTotp("000000"))
        assertEquals(LoginStep.SignedIn, auth.submitTotp("123456"))
        repeat(5) { server.takeRequest() }
        assertEquals(JsonPrimitive("123456"), ApiJson.parseToJsonElement(server.takeRequest().text()).jsonObject["token"])
    }

    @Test
    fun `2FA lockout and email verification are recognised`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"error":"Too many failed attempts. Please log in again.","lockout":true}""", 401))
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":true,"requireVerification":true}"""))
        assertEquals(LoginStep.Lockout("Too many failed attempts. Please log in again."), auth.submitTotp("1"))
        assertEquals(LoginStep.NeedEmailCode(null), auth.login("a@b.c", "pw", null))
    }

    @Test
    fun `token cap answers with a message pointing to the web settings`() = runTest {
        server.enqueue(json(catalogue)) // GET /api/tokens needs no CSRF token
        server.enqueue(csrf)
        server.enqueue(json("""{"ok":false,"error":"token limit reached"}""", 409))
        try {
            auth.mintToken("x")
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertTrue(e.message!!.contains("API tokens"))
        }
    }

    @Test
    fun `a server without the token endpoint is reported as too old`() = runTest {
        server.enqueue(json("""{"error":"not found"}""", 404))
        try {
            auth.mintToken("x")
            fail("expected ApiException")
        } catch (e: ApiException) {
            assertEquals(AuthClient.OLD_SERVER, e.message)
        }
    }

    @Test
    fun `sign-out revokes the app's own token with the stored session, then logs out`() = runTest {
        server.enqueue(json("""{"token":"csrf-xyz"}"""))
        server.enqueue(json("""{"ok":true}"""))
        server.enqueue(json("""{"ok":true}"""))

        val revoked = AuthClient.revokeAndLogout(server.url("/").toString(), OkHttpClient().asTransport(), "schautrack.sid=authed2", 42)

        assertTrue(revoked)
        assertEquals("schautrack.sid=authed2", server.takeRequest().headers["Cookie"])
        val del = server.takeRequest()
        assertEquals("/api/tokens/42/delete", del.url.encodedPath)
        assertEquals("csrf-xyz", del.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=authed2", del.headers["Cookie"])
        assertEquals("/api/auth/logout", server.takeRequest().url.encodedPath)
    }

    @Test
    fun `sign-out with an expired session reports the token as not revoked`() = runTest {
        server.enqueue(json("""{"token":"csrf-xyz"}"""))
        server.enqueue(json("""{"ok":false,"error":"Unauthorized"}""", 401))
        server.enqueue(json("""{"ok":false}""", 401))
        assertEquals(false, AuthClient.revokeAndLogout(server.url("/").toString(), OkHttpClient().asTransport(), "schautrack.sid=old", 42))
    }

    private val csrfRejected = json("""{"error":"Invalid CSRF token"}""", 403)

    @Test
    fun `every sign-in submit reads the CSRF token again instead of reusing a cached one`() = runTest {
        server.enqueue(json("""{"token":"tok-1"}""", 200, "Set-Cookie" to "schautrack.sid=anon1; Path=/; HttpOnly"))
        server.enqueue(json("""{"ok":false,"error":"Invalid credentials."}""", 401))
        // The anonymous session lapsed meanwhile: the server hands out a new one.
        server.enqueue(json("""{"token":"tok-2"}""", 200, "Set-Cookie" to "schautrack.sid=anon2; Path=/; HttpOnly"))
        server.enqueue(json("""{"ok":true}"""))

        assertEquals(LoginStep.Failed("Invalid credentials."), auth.login("a@b.c", "bad", null))
        assertEquals(LoginStep.SignedIn, auth.login("a@b.c", "pw", null))

        assertEquals("/api/csrf", server.takeRequest().url.encodedPath)
        assertEquals("tok-1", server.takeRequest().headers["X-CSRF-Token"])
        assertEquals("/api/csrf", server.takeRequest().url.encodedPath)
        val second = server.takeRequest()
        assertEquals("/api/auth/login", second.url.encodedPath)
        assertEquals("tok-2", second.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=anon2", second.headers["Cookie"])
    }

    @Test
    fun `a rejected CSRF token is dropped with its cookie, refetched, and the request retried once`() = runTest {
        server.enqueue(json("""{"token":"stale"}""", 200, "Set-Cookie" to "schautrack.sid=gone; Path=/; HttpOnly"))
        server.enqueue(csrfRejected)
        server.enqueue(json("""{"token":"fresh"}""", 200, "Set-Cookie" to "schautrack.sid=anon2; Path=/; HttpOnly"))
        server.enqueue(json("""{"ok":true}"""))

        assertEquals(LoginStep.SignedIn, auth.login("a@b.c", "pw", null))

        server.takeRequest()
        assertEquals("stale", server.takeRequest().headers["X-CSRF-Token"])
        val refetch = server.takeRequest()
        assertEquals("/api/csrf", refetch.url.encodedPath)
        assertNull("the dead session's cookie must not be sent again", refetch.headers["Cookie"])
        val retry = server.takeRequest()
        assertEquals("/api/auth/login", retry.url.encodedPath)
        assertEquals("fresh", retry.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=anon2", retry.headers["Cookie"])
    }

    @Test
    fun `a second CSRF rejection is reported, never retried again`() = runTest {
        server.enqueue(csrf)
        server.enqueue(csrfRejected)
        server.enqueue(csrf)
        server.enqueue(csrfRejected)

        assertEquals(LoginStep.Failed("Invalid CSRF token"), auth.login("a@b.c", "pw", null))
        assertEquals(4, server.requestCount)
    }

    @Test
    fun `sign-out retries once when the stored session's CSRF token is rejected`() = runTest {
        server.enqueue(json("""{"token":"csrf-xyz"}"""))
        server.enqueue(csrfRejected)
        server.enqueue(json("""{"token":"csrf-new"}"""))
        server.enqueue(json("""{"ok":true}"""))
        server.enqueue(json("""{"ok":true}"""))

        assertTrue(AuthClient.revokeAndLogout(server.url("/").toString(), OkHttpClient().asTransport(), "schautrack.sid=authed2", 42))
        repeat(3) { server.takeRequest() }
        val retry = server.takeRequest()
        assertEquals("/api/tokens/42/delete", retry.url.encodedPath)
        assertEquals("csrf-new", retry.headers["X-CSRF-Token"])
    }

    /**
     * The production incident: the sign-in screen stays open past the
     * anonymous session's lifetime, the server forgets the session, and every
     * later submit with the cached token got 403 "Invalid CSRF token".
     * This fake keeps sessions like the server does (token per session id).
     */
    @Test
    fun `sign-in still works after the server forgot the session behind the cached token`() = runTest {
        val sessions = mutableMapOf<String, String>()
        var n = 0
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val sid = request.headers["Cookie"]?.substringAfter("schautrack.sid=")?.substringBefore(';')
                val path = request.url.encodedPath
                if (path == "/api/csrf") {
                    val live = sid?.takeIf { it in sessions }
                    if (live != null) return json("""{"token":"${sessions[live]}"}""")
                    n++
                    sessions["s$n"] = "t$n"
                    return json("""{"token":"t$n"}""", 200, "Set-Cookie" to "schautrack.sid=s$n; Path=/; HttpOnly")
                }
                if (sid == null || sessions[sid] == null || sessions[sid] != request.headers["X-CSRF-Token"]) return csrfRejected
                val pw = ApiJson.parseToJsonElement(request.text()).jsonObject["password"]
                return if (pw == JsonPrimitive("pw")) json("""{"ok":true}""") else json("""{"ok":false,"error":"Invalid credentials."}""", 401)
            }
        }

        assertEquals(LoginStep.Failed("Invalid credentials."), auth.login("a@b.c", "typo", null))
        sessions.clear() // 15 minutes later the anonymous session has expired
        assertEquals(LoginStep.SignedIn, auth.login("a@b.c", "pw", null))
    }
}
