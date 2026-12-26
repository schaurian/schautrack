package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.http.asTransport
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.Fixtures.json
import to.schauer.schautrack.data.http.SessionCookieJar
import to.schauer.schautrack.data.http.SessionHttp
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.text
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class SessionClientsTest {
    private val server = MockWebServer()
    private lateinit var http: SessionHttp

    @Before
    fun setUp() {
        server.start()
        val base = server.url("/")
        http = SessionHttp(base.toString(), OkHttpClient().asTransport(), SessionCookieJar(base.toString(), "schautrack.sid=s1"))
    }

    /** The first write fetches the CSRF token; later writes reuse it. */
    private fun csrf() = server.enqueue(json("""{"token":"csrf-1"}"""))

    @After
    fun tearDown() = server.close()

    private fun body(i: Int = 0): JsonObject {
        repeat(i) { server.takeRequest() }
        return ApiJson.parseToJsonElement(server.takeRequest().text()).jsonObject
    }

    // Test 8: unset is "" on the wire — the server stores what it is given and
    // reads "" as unset; the web's "__unset__" is only a Select sentinel it maps to "".
    @Test
    fun `admin saveSettings sends an unset key as an empty string`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":true,"message":"Settings updated."}"""))
        AdminClient(http).saveSettings(mapOf("smtp_host" to null, "smtp_port" to "587"))
        server.takeRequest() // csrf
        val req = server.takeRequest()
        assertEquals("/admin/settings", req.url.encodedPath)
        assertEquals("csrf-1", req.headers["X-CSRF-Token"])
        val settings = ApiJson.parseToJsonElement(req.text()).jsonObject["settings"]!!.jsonObject
        assertEquals(JsonPrimitive(""), settings["smtp_host"])
        assertEquals(JsonPrimitive("587"), settings["smtp_port"])
    }

    @Test
    fun `admin overview pages by 25 with the sort`() = runTest {
        server.enqueue(
            json(
                """{"users":[{"id":3,"email":"a@b.c","email_verified":true,"created_at":"x","last_login_at":null}],
                "settings":{"smtp_host":{"value":"mail","source":"env","section":"smtp","secret":false,"isSet":true,"envVar":"SMTP_HOST"}},
                "settingsOrder":["smtp_host"]}""",
            ),
        )
        val o = AdminClient(http).overview(AdminSort.LastLoginDesc, page = 2)
        val url = server.takeRequest().url
        assertEquals("/api/admin", url.encodedPath)
        assertEquals("last_login", url.queryParameter("sort"))
        assertEquals("desc", url.queryParameter("order"))
        assertEquals("25", url.queryParameter("limit"))
        assertEquals("50", url.queryParameter("offset"))
        assertEquals("env", o.settings["smtp_host"]?.source)
        assertEquals(listOf(3L), o.users.map { it.id })
    }

    // Test 10
    @Test
    fun `revokeToken posts to the token's delete route with CSRF`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":true}"""))
        SessionAuthClient(http).revokeToken(42)
        server.takeRequest()
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/api/tokens/42/delete", req.url.encodedPath)
        assertEquals("csrf-1", req.headers["X-CSRF-Token"])
        assertEquals("schautrack.sid=s1", req.headers["Cookie"])
    }

    @Test
    fun `createToken behind step-up throws StepUpRequired`() = runTest {
        csrf()
        server.enqueue(json("""{"error":"step_up_required","requireStepUp":true,"methods":["oidc"],"totpRequired":false}""", 403))
        try {
            AccountClient(http).createToken("CLI", listOf("entries:read"), null)
            fail("expected StepUpRequired")
        } catch (e: StepUpRequired) {
            assertEquals(1, e.methods.size)
        }
        val sent = body(1)
        assertEquals(JsonPrimitive("CLI"), sent["name"])
        assertTrue("expires_in_days" in sent)
    }

    @Test
    fun `passkey begin unwraps publicKey, OIDC start URL carries the PKCE challenge`() = runTest {
        csrf()
        server.enqueue(json("""{"publicKey":{"challenge":"abc","rpId":"x"}}"""))
        val auth = SessionAuthClient(http)
        assertEquals("""{"challenge":"abc","rpId":"x"}""", auth.passkeyLoginBegin())
        val begin = server.let { it.takeRequest(); it.takeRequest() }.url
        assertEquals("/passkeys/login/begin", begin.encodedPath)
        assertNull(begin.queryParameter("expect_email"))
        server.enqueue(json("""{"publicKey":{"challenge":"abc","rpId":"x"}}"""))
        auth.passkeyLoginBegin(expectEmail = "me+x@example.org")
        assertEquals("me+x@example.org", server.takeRequest().url.queryParameter("expect_email"))

        val url = auth.oidcStartUrl("E9Mel", "st-0123456789012345678901", OidcPurpose.StepUp, "to.schauer.schautrack:/oidc-done")
        assertEquals("st-0123456789012345678901", url.queryParameter("state"))
        assertNull(url.queryParameter("expect_email"))
        assertEquals("a@b.c", auth.oidcStartUrl("E9Mel", "s", OidcPurpose.Login, "x:/oidc-done", expectEmail = "a@b.c").queryParameter("expect_email"))
        assertEquals("/api/auth/oidc/login", url.encodedPath)
        assertEquals("android", url.queryParameter("client"))
        assertEquals("E9Mel", url.queryParameter("code_challenge"))
        assertEquals("step-up", url.queryParameter("purpose"))
        assertEquals("to.schauer.schautrack:/oidc-done", url.queryParameter("redirect_uri"))
    }

    @Test
    fun `oidc exchange answers SignedIn on ok and a failure for invalid_code`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":true}"""))
        server.enqueue(json("""{"ok":false,"error":"invalid_code"}""", 400))
        val auth = SessionAuthClient(http)
        assertEquals(LoginStep.SignedIn, auth.oidcExchange("c1", "v1", "st1"))
        assertEquals(LoginStep.Failed("invalid_code"), auth.oidcExchange("c1", "v1", "st1"))
        val sent = body(1)
        assertEquals(JsonPrimitive("v1"), sent["code_verifier"])
        assertEquals(JsonPrimitive("st1"), sent["state"])
    }

    @Test
    fun `register maps captcha, invite and verification answers`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":false,"error":"Registration requires an invite code.","requireInviteCode":true}""", 403))
        server.enqueue(json("""{"ok":true,"requireCaptcha":true,"captchaSvg":"<svg/>","captchaQuestion":"two plus two?"}"""))
        server.enqueue(json("""{"ok":true,"requireVerification":true}"""))
        val auth = SessionAuthClient(http)
        val creds = RegisterStep.Credentials("a@b.c", "pw", "Europe/Berlin", null, legalAccepted = true, healthConsent = true)
        assertEquals(RegisterResult.Failed("Registration requires an invite code.", inviteRequired = true), auth.register(creds))
        assertEquals(RegisterResult.NeedCaptcha("two plus two?", null), auth.register(creds))
        assertEquals(RegisterResult.NeedVerification, auth.register(RegisterStep.CaptchaAnswer("4")))
        val first = body(1)
        assertEquals(JsonPrimitive("credentials"), first["step"])
        assertTrue("invite_code" !in first)
    }

    @Test
    fun `import sends multipart with dry_run, export streams the body`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":true,"dry_run":true,"message":"Would import 3 entries. Nothing was written.","skipped":{"total":1,"reported":1,"rows":[{"kind":"entry","index":2,"reason":"invalid_amount"}]}}"""))
        server.enqueue(json("""{"entries":[1,2,3]}"""))
        val account = AccountClient(http)
        val report = account.import("""{"entries":[]}""".toByteArray(), dryRun = true)
        val out = ByteArrayOutputStream()
        account.export { out.write(it) }

        assertTrue(report.dryRun)
        assertEquals("invalid_amount", report.skipped.rows.single().reason)
        assertEquals("""{"entries":[1,2,3]}""", out.toString())
        server.takeRequest()
        val imp = server.takeRequest()
        assertEquals("/settings/import", imp.url.encodedPath)
        assertTrue(imp.headers["Content-Type"]!!.startsWith("multipart/form-data"))
        val text = imp.text()
        assertTrue(text, "name=\"import_file\"" in text && "name=\"dry_run\"" in text)
        assertEquals("/settings/export", server.takeRequest().url.encodedPath)
    }

    @Test
    fun `AI settings send only the given fields`() = runTest {
        csrf()
        server.enqueue(json("""{"ok":true,"message":"AI settings saved."}"""))
        AccountClient(http).aiSettings(AiSettingsInput(provider = Optional.Value("openai"), model = Optional.Value("gpt")))
        assertEquals("""{"ai_provider":"openai","ai_model":"gpt"}""", body(1).toString())
    }

    @Test
    fun `settings overlays the me user so passkeyCount and isAdmin are read`() = runTest {
        server.enqueue(
            json(
                """{"user":{"id":7,"email":"ana@example.org","totpEnabled":true,"aiKeyLast4":"abcd","authMethod":"password"},
                "hasTempSecret":false,"oidcAccounts":[{"ID":3,"UserID":7,"Provider":"pocket-id","Subject":"s","Email":"a@id.org","CreatedAt":"x"}],
                "timezones":["UTC","Europe/Berlin"]}""",
            ),
        )
        server.enqueue(json("""{"user":{"id":7,"email":"ana@example.org","passkeyCount":2,"hasGlobalAiConfig":true},"isAdmin":true,"pendingLinkRequests":0}"""))
        val s = AccountClient(http).settings()
        assertEquals(2, s.user.passkeyCount)
        assertTrue(s.user.hasGlobalAiConfig)
        assertTrue(s.user.totpEnabled)
        assertEquals("abcd", s.user.aiKeyLast4)
        assertTrue(s.isAdmin)
        assertEquals(3L, s.oidcAccounts.single().id)
        assertEquals("a@id.org", s.oidcAccounts.single().email)
        assertEquals(listOf("UTC", "Europe/Berlin"), s.timezones)
    }

    // Server #900 gave service.OIDCAccount json tags; the app required "ID" and crashed
    // opening Account for every account with an SSO link (seen on staging, 2026-12-25).
    @Test
    fun `settings reads OIDC accounts with the lower-case keys of newer servers`() = runTest {
        server.enqueue(
            json(
                """{"user":{"id":7,"email":"ana@example.org"},"hasTempSecret":false,
                "oidcAccounts":[{"id":4,"userId":7,"provider":"https://accounts.google.com","subject":"s","email":"b@id.org","createdAt":"y"}]}""",
            ),
        )
        server.enqueue(json("""{"user":{"id":7,"email":"ana@example.org"},"isAdmin":false,"pendingLinkRequests":0}"""))
        val a = AccountClient(http).settings().oidcAccounts.single()
        assertEquals(4L, a.id)
        assertEquals("https://accounts.google.com", a.provider)
        assertEquals("b@id.org", a.email)
    }

    // The server sends both spellings at once (internal/service/oidc.go, oidcAccountWire)
    // so installed apps that require "ID" keep working; @JsonNames must not trip over it.
    @Test
    fun `settings reads OIDC accounts sent with both key spellings at once`() = runTest {
        server.enqueue(
            json(
                """{"user":{"id":7,"email":"ana@example.org"},"hasTempSecret":false,
                "oidcAccounts":[{"id":5,"userId":7,"provider":"pocket-id","subject":"s","email":"c@id.org","createdAt":"z",
                "ID":5,"UserID":7,"Provider":"pocket-id","Subject":"s","Email":"c@id.org","CreatedAt":"z"}]}""",
            ),
        )
        server.enqueue(json("""{"user":{"id":7,"email":"ana@example.org"},"isAdmin":false,"pendingLinkRequests":0}"""))
        val a = AccountClient(http).settings().oidcAccounts.single()
        assertEquals(5L, a.id)
        assertEquals("pocket-id", a.provider)
        assertEquals("c@id.org", a.email)
        assertEquals("z", a.createdAt)
    }
}
