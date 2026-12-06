package to.schauer.schautrack.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.AuthApi
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.ui.login.LoginStage
import to.schauer.schautrack.ui.login.LoginViewModel

class LoginViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private class ScriptedAuth(vararg steps: LoginStep) : AuthApi {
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
        apiFactory = { _, token -> assertEquals("stk_t", token); FakeApi() },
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
}
