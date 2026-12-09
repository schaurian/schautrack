package to.schauer.schautrack.ui

import to.schauer.schautrack.resources.*
import to.schauer.schautrack.fakes.FakeMeApi
import androidx.lifecycle.SavedStateHandle
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.ui.login.LoginStage
import to.schauer.schautrack.ui.login.LoginViewModel
import to.schauer.schautrack.ui.login.OidcHandoff
import to.schauer.schautrack.ui.login.PASSKEY_ACCOUNT_MISMATCH
import to.schauer.schautrack.ui.shell.OidcRedirect
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.data.auth.Pkce

class LoginViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private class ScriptedAuth(vararg steps: LoginStep) : AuthApi by FakeAuthApi() {
        val queue = ArrayDeque(steps.toList())
        val calls = mutableListOf<String>()
        var mintError: ApiException? = null
        override suspend fun login(email: String, password: String, captcha: String?): LoginStep {
            calls += "login:$email:$captcha"; return queue.removeFirst()
        }
        override suspend fun submitTotp(code: String): LoginStep { calls += "totp:$code"; return queue.removeFirst() }
        override suspend fun verifyEmail(code: String): LoginStep { calls += "verify:$code"; return queue.removeFirst() }
        override suspend fun mintToken(name: String): MintedToken {
            calls += "mint:$name"; mintError?.let { throw it }; return MintedToken("stk_t", 42)
        }
        override fun sessionCookie() = "schautrack.sid=s1"
    }

    private val store = FakeStore()
    private val authsCreated = mutableListOf<String>()

    private fun vm(auth: ScriptedAuth, cleartext: Boolean = false) = LoginViewModel(
        store = store,
        authFactory = { base -> authsCreated += base; auth },
        apiFactory = { _, token -> assertEquals("stk_t", token); FakeMeApi() },
        normalizeUrl = { raw -> raw.trim().ifEmpty { null }?.let { if (it.startsWith("http")) it else "https://$it" }?.trimEnd('/') },
        cleartextAllowed = { cleartext },
        tokenName = "Android app (test)",
    )

    @Test
    fun `password login mints a token, checks it and saves the session`() {
        val auth = ScriptedAuth(LoginStep.SignedIn)
        val vm = vm(auth)
        vm.onServer("track.example.org/")
        vm.onEmail("ana@example.org")
        vm.onPassword("pw")
        vm.submit()

        val s = vm.state.value
        assertNotNull(s.signedIn)
        assertEquals(listOf("https://track.example.org"), authsCreated)
        assertEquals(listOf("login:ana@example.org:null", "mint:Android app (test)"), auth.calls)
        val saved = store.saved!!
        assertEquals("https://track.example.org", saved.serverUrl)
        assertEquals("stk_t", saved.token)
        assertEquals(42L, saved.tokenId)
        assertEquals("schautrack.sid=s1", saved.sessionCookie)
        assertEquals("", s.password) // not kept in memory after sign-in
    }

    @Test
    fun `the server address is remembered on submit, even when sign-in fails`() {
        val vm = vm(ScriptedAuth(LoginStep.Failed("Invalid email or password.")))
        vm.onServer("mine.example.org/")
        vm.onEmail("ana@example.org")
        vm.onPassword("wrong")
        vm.submit()

        assertNull(store.saved)
        assertEquals("https://mine.example.org", store.serverUrl)
        // The next login form (a new launch) starts from it.
        assertEquals("https://mine.example.org", vm(ScriptedAuth()).state.value.server)
    }

    // Round-2 finding 23: re-auth signs in on the stored server as the same account; neither can be edited.
    @Test
    fun `re-auth keeps the stored server and the account's email`() {
        store.serverUrl = "https://track.example.org"
        val auth = ScriptedAuth(LoginStep.SignedIn)
        val vm = vm(auth)
        vm.lockIdentity("ana@example.org")
        vm.onServer("https://other.example.net")
        vm.onEmail("bo@example.org")
        assertEquals("ana@example.org", vm.state.value.email)
        assertEquals("https://track.example.org", vm.state.value.server.trimEnd('/'))
        vm.onPassword("pw")
        vm.submit()
        assertEquals(listOf("https://track.example.org"), authsCreated)
        assertEquals("login:ana@example.org:null", auth.calls.first())
    }

    @Test
    fun `plain http is refused where the platform forbids cleartext`() {
        val auth = ScriptedAuth(LoginStep.SignedIn)
        val vm = vm(auth, cleartext = false)
        vm.onServer("http://track.example.org")
        vm.onEmail("a@b.c"); vm.onPassword("pw")
        vm.submit()
        assertTrue(vm.state.value.error!!.contains("HTTPS"))
        assertTrue(auth.calls.isEmpty())
        assertNull(store.saved)
    }

    @Test
    fun `plain http is allowed where the platform permits it (debug builds)`() {
        val vm = vm(ScriptedAuth(LoginStep.SignedIn), cleartext = true)
        vm.onServer("http://10.0.2.2:3000")
        vm.onEmail("a@b.c"); vm.onPassword("pw")
        vm.submit()
        assertEquals("http://10.0.2.2:3000", store.saved?.serverUrl)
    }

    @Test
    fun `captcha then 2FA then signed in, on one auth client`() {
        val auth = ScriptedAuth(
            LoginStep.NeedCaptcha("What is two plus five?", "Invalid credentials."),
            LoginStep.NeedTotp(null),
            LoginStep.NeedTotp("Invalid 2FA code."),
            LoginStep.SignedIn,
        )
        val vm = vm(auth)
        vm.onEmail("a@b.c"); vm.onPassword("pw")
        vm.submit()
        assertEquals("What is two plus five?", vm.state.value.captchaQuestion)
        assertEquals("Invalid credentials.", vm.state.value.error)

        vm.submit() // no answer yet
        assertEquals(1, auth.calls.size)

        vm.onCaptcha("7")
        vm.submit()
        assertEquals(LoginStage.Totp, vm.state.value.stage)

        vm.onCode("000000"); vm.submit()
        assertEquals("Invalid 2FA code.", vm.state.value.error)
        vm.onCode("123456"); vm.submit()

        assertNotNull(vm.state.value.signedIn)
        assertEquals(listOf("login:a@b.c:null", "login:a@b.c:7", "totp:000000", "totp:123456", "mint:Android app (test)"), auth.calls)
        assertEquals(1, authsCreated.size) // the captcha/2FA state lives in that one cookie jar
    }

    @Test
    fun `a server too old for the app suggests the web version`() {
        val auth = ScriptedAuth(LoginStep.SignedIn).apply { mintError = ApiException(404, null, AuthClient.OLD_SERVER) }
        val vm = vm(auth)
        vm.onEmail("a@b.c"); vm.onPassword("pw")
        vm.submit()
        assertTrue(vm.state.value.suggestWeb)
        assertNull(store.saved)
    }

    // ---- L6: SSO handoff and passkeys ----

    private fun ssoVm(auth: FakeAuthApi, saved: SavedStateHandle) = LoginViewModel(
        store = store,
        authFactory = { base -> authsCreated += base; auth },
        apiFactory = { _, _ -> FakeMeApi() },
        normalizeUrl = { raw -> raw.trim().ifEmpty { null }?.trimEnd('/') },
        cleartextAllowed = { true },
        tokenName = "Android app (test)",
    ).also { it.attachHandoff(OidcHandoff(saved)) }

    /** Plan L6 test 1 (M-L6-1): the verifier survives recreation and serves exactly one exchange. */
    @Test
    fun `sso verifier survives saved-state recreation and is used for one exchange only`() {
        val first = SavedStateHandle()
        val auth1 = FakeAuthApi("https://track.example.org")
        val vm1 = ssoVm(auth1, first)
        vm1.onServer("https://track.example.org")
        vm1.ssoStart("to.schauer.schautrack.debug")
        val start = vm1.state.value.openUrl!!.toHttpUrl()
        assertEquals("to.schauer.schautrack.debug:/oidc-done", start.queryParameter("redirect_uri"))
        assertEquals("login", start.queryParameter("purpose"))
        val challenge = start.queryParameter("code_challenge")!!
        val state = start.queryParameter("state")!!

        // Process death: only the saved state comes back, in a new ViewModel with a new client.
        val restored = SavedStateHandle(first.keys().associateWith { first.get<Any>(it) })
        val auth2 = FakeAuthApi("https://track.example.org")
        val vm2 = ssoVm(auth2, restored)
        vm2.onOidcRedirect(OidcRedirect(code = "code-one", error = null, state = state))

        val exchanges = auth2.calls("oidcExchange")
        assertEquals(1, exchanges.size)
        assertEquals("code-one", exchanges[0].args[0])
        assertEquals(challenge, Pkce.challengeOf(exchanges[0].args[1] as String))
        assertEquals(state, exchanges[0].args[2])
        assertNotNull(vm2.state.value.signedIn)
        assertEquals("https://track.example.org", store.saved?.serverUrl)
        assertEquals(1, auth2.calls("mintToken").size)

        // A second redirect (another code) after the exchange finds no verifier: no second exchange.
        vm2.onOidcRedirect(OidcRedirect(code = "code-two", error = null, state = state))
        assertEquals(1, auth2.calls("oidcExchange").size)
    }

    @Test
    fun `a redirect without a pending handoff is ignored`() {
        val auth = FakeAuthApi()
        val vm = ssoVm(auth, SavedStateHandle())
        vm.onOidcRedirect(OidcRedirect(code = "stray", error = null))
        assertTrue(auth.calls("oidcExchange").isEmpty())
        assertNull(vm.state.value.signedIn)
    }

    @Test
    fun `an error redirect shows the web copy and drops the verifier`() {
        val auth = FakeAuthApi()
        val saved = SavedStateHandle()
        val vm = ssoVm(auth, saved)
        vm.onServer("https://track.example.org")
        vm.ssoStart("app.id")
        val state = vm.state.value.openUrl!!.toHttpUrl().queryParameter("state")
        vm.onOidcRedirect(OidcRedirect(code = null, error = "registration_disabled", state = state))
        assertEquals(Res.string.auth__oidc_login_registration_disabled, vm.state.value.errorRes)
        assertNull(saved.get<String>(OidcHandoff.KEY_VERIFIER))
    }

    /** Review finding 22: a forged redirect (another state, or none) neither cancels nor spends the pending sign-in. */
    @Test
    fun `a redirect without the attempt's state changes nothing and the real one still signs in`() {
        val auth = FakeAuthApi()
        val saved = SavedStateHandle()
        val vm = ssoVm(auth, saved)
        vm.onServer("https://track.example.org")
        vm.ssoStart("app.id")
        val state = vm.state.value.openUrl!!.toHttpUrl().queryParameter("state")!!
        assertTrue("state is at least 22 characters", state.length >= 22)

        vm.onOidcRedirect(OidcRedirect(code = null, error = "access_denied", state = "forged-state-forged-state"))
        vm.onOidcRedirect(OidcRedirect(code = null, error = "access_denied", state = null))
        vm.onOidcRedirect(OidcRedirect(code = "forged-code", error = null, state = "forged-state-forged-state"))
        vm.onOidcRedirect(OidcRedirect(code = "forged-code", error = null, state = null))
        assertTrue(auth.calls("oidcExchange").isEmpty())
        assertNull(vm.state.value.errorRes)
        assertNotNull("the verifier survives", saved.get<String>(OidcHandoff.KEY_VERIFIER))

        vm.onOidcRedirect(OidcRedirect(code = "real-code", error = null, state = state))
        assertEquals(listOf("real-code"), auth.calls("oidcExchange").map { it.args[0] })
        assertNotNull(vm.state.value.signedIn)
    }

    /** Review finding 23: a re-auth (identity locked) binds SSO and passkey sign-in to the locked account. */
    @Test
    fun `re-auth sends the locked email with SSO and passkey sign-in, a normal login sends none`() {
        val auth = FakeAuthApi()
        val vm = ssoVm(auth, SavedStateHandle())
        vm.onServer("https://track.example.org")
        vm.ssoStart("app.id")
        assertNull(vm.state.value.openUrl!!.toHttpUrl().queryParameter("expect_email"))
        vm.passkeyStart()
        assertEquals(listOf<Any?>(null), auth.calls("passkeyLoginBegin").single().args)

        val auth2 = FakeAuthApi()
        val locked = ssoVm(auth2, SavedStateHandle())
        locked.onServer("https://track.example.org")
        locked.lockIdentity("me@example.org")
        locked.ssoStart("app.id")
        assertEquals("me@example.org", locked.state.value.openUrl!!.toHttpUrl().queryParameter("expect_email"))
        locked.passkeyStart()
        assertEquals(listOf<Any?>("me@example.org"), auth2.calls("passkeyLoginBegin").single().args)
    }

    @Test
    fun `a passkey of another account on re-auth shows the re-auth copy`() {
        val auth = FakeAuthApi().apply { steps.add(LoginStep.Failed(PASSKEY_ACCOUNT_MISMATCH)) }
        val vm = ssoVm(auth, SavedStateHandle())
        vm.onServer("https://track.example.org")
        vm.lockIdentity("me@example.org")
        vm.passkeyStart()
        vm.passkeyResult("""{"id":"cred"}""")
        assertEquals(Res.string.reauth_other_account, vm.state.value.errorRes)
        assertNull(vm.state.value.error)
        assertNull(vm.state.value.signedIn)
    }

    @Test
    fun `a failed exchange maps to the web copy`() {
        val auth = FakeAuthApi().apply { steps.add(LoginStep.Failed("invalid_code")) }
        val vm = ssoVm(auth, SavedStateHandle())
        vm.onServer("https://track.example.org")
        vm.ssoStart("app.id")
        vm.onOidcRedirect(OidcRedirect(code = "c", error = null, state = vm.state.value.openUrl!!.toHttpUrl().queryParameter("state")))
        assertEquals(Res.string.auth__oidc_login_exchange_failed, vm.state.value.errorRes)
        assertNull(vm.state.value.signedIn)
    }

    /** Plan L6 test 2: a look-alike redirect from another scheme never reaches the exchange. */
    @Test
    fun `the redirect bus rejects another app's scheme`() {
        val bus = OidcRedirectBus("to.schauer.schautrack")
        assertFalse(bus.offer("evil.app", "/oidc-done", "c", null))
        assertFalse(bus.offer("to.schauer.schautrack", "/other", "c", null))
        assertNull(bus.consume())
        assertTrue(bus.offer("to.schauer.schautrack", "/oidc-done", "c", null))
    }

    @Test
    fun `passkey sign-in finishes on the client that began it and mints there`() {
        val auth = FakeAuthApi()
        val vm = ssoVm(auth, SavedStateHandle())
        vm.onServer("https://track.example.org")
        vm.passkeyStart()
        assertEquals("""{"challenge":"c"}""", vm.state.value.passkeyRequest)
        vm.passkeyResult("""{"id":"cred"}""")
        assertEquals(listOf("passkeyLoginBegin", "passkeyLoginFinish", "mintToken"), auth.calls.map { it.name })
        assertNotNull(vm.state.value.signedIn)
        assertNull(vm.state.value.passkeyRequest)
    }

    @Test
    fun `a cancelled passkey prompt is not an error`() {
        val vm = ssoVm(FakeAuthApi(), SavedStateHandle())
        vm.onServer("https://track.example.org")
        vm.passkeyStart()
        vm.passkeyFailed(null, cancelled = true)
        assertNull(vm.state.value.error)
        assertNull(vm.state.value.errorRes)
        assertFalse(vm.state.value.passkeyBusy)
        vm.passkeyStart()
        vm.passkeyFailed(null, cancelled = false)
        assertEquals(Res.string.auth__login_passkeyloginfailed, vm.state.value.errorRes)
    }
}
