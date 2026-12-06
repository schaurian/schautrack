package to.schauer.schautrack.data

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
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
        auth = AuthClient(server.url("/").toString(), OkHttpClient())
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
        assertEquals(
            JsonArray(listOf("entries:write", "weight:write", "settings:write", "links:read").map { JsonPrimitive(it) }),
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
        server.enqueue(json("""{"ok":false,"error":"Invalid 2FA code."}""", 401))
        server.enqueue(json("""{"ok":true}"""))

        assertEquals(LoginStep.NeedTotp(null), auth.login("a@b.c", "pw", null))
        assertEquals(LoginStep.NeedTotp("Invalid 2FA code."), auth.submitTotp("000000"))
        assertEquals(LoginStep.SignedIn, auth.submitTotp("123456"))
        server.takeRequest(); server.takeRequest(); server.takeRequest()
        assertEquals(JsonPrimitive("123456"), ApiJson.parseToJsonElement(server.takeRequest().text()).jsonObject["token"])
    }

    @Test
    fun `2FA lockout and email verification are recognised`() = runTest {
        server.enqueue(csrf)
        server.enqueue(json("""{"error":"Too many failed attempts. Please log in again.","lockout":true}""", 401))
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

        val revoked = AuthClient.revokeAndLogout(server.url("/").toString(), OkHttpClient(), "schautrack.sid=authed2", 42)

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
        assertEquals(false, AuthClient.revokeAndLogout(server.url("/").toString(), OkHttpClient(), "schautrack.sid=old", 42))
    }
}
