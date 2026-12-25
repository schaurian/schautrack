package to.schauer.schautrack.ui.account

import to.schauer.schautrack.data.http.SessionExpired
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.OidcProvider
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.ui.shell.OidcRedirect

@OptIn(ExperimentalCoroutinesApi::class)
class StepUpModelTest {
    private val f = FakeApis()
    private val scope = CoroutineScope(UnconfinedTestDispatcher())

    @Test
    fun `password and TOTP go to step-up and finish the sheet`() {
        val m = StepUpModel(f.apis, StepUpRequired(setOf(StepUpMethod.Password), true), scope, 36)
        m.password("pw", "123456")
        assertEquals(listOf<Any?>("pw", "123456"), f.stepUp.calls("password").single().args)
        assertTrue(m.state.value.done)
    }

    @Test
    fun `a wrong password shows the error and stays open`() {
        val m = StepUpModel(f.apis, StepUpRequired(setOf(StepUpMethod.Password), false), scope, 36)
        f.stepUp.failNext(ApiException(401, null, "Incorrect password."))
        m.password("bad", null)
        assertFalse(m.state.value.done)
        assertEquals("Incorrect password.", m.state.value.error)
    }

    // Sweep APP-7: no password fixes an ended session; the sheet hands over to re-auth.
    @Test
    fun `an ended session closes the sheet for re-auth instead of showing an error`() {
        val m = StepUpModel(f.apis, StepUpRequired(setOf(StepUpMethod.Password), false), scope, 36)
        f.stepUp.failNext(SessionExpired("Authentication required"))
        m.password("right", null)
        assertTrue(m.state.value.sessionExpired)
        assertEquals(null, m.state.value.error)
        assertFalse(m.state.value.failed)
    }

    @Test
    fun `passkey is hidden below Android 14`() {
        val req = StepUpRequired(setOf(StepUpMethod.Password, StepUpMethod.Passkey), false)
        assertFalse(StepUpForm.of(req, 33, null).passkey)
        assertTrue(StepUpForm.of(req, 34, null).passkey)
    }

    @Test
    fun `SSO step-up redeems the handoff code once with the verifier`() {
        f.auth.authInfo = AuthInfo(oidc = OidcProvider(label = "Pocket ID"))
        val m = StepUpModel(f.apis, StepUpRequired(setOf(StepUpMethod.Oidc), false), scope, 36)
        assertTrue(m.state.value.form.oidc)
        val url = m.oidcUrl("to.schauer.schautrack:/oidc-done")
        assertTrue(url.contains("purpose=step-up"))
        val state = url.toHttpUrl().queryParameter("state")!!
        // Review finding 22: a forged redirect (another state) is ignored and spends nothing.
        m.oidcRedirect(OidcRedirect("forged", null, "forged-state-forged-state"))
        m.oidcRedirect(OidcRedirect(null, "access_denied", null))
        assertTrue(f.auth.calls("oidcExchange").isEmpty())
        assertFalse(m.state.value.failed)
        m.oidcRedirect(OidcRedirect("abc", null, state))
        m.oidcRedirect(OidcRedirect("abc", null, state))
        assertEquals(1, f.auth.calls("oidcExchange").size)
        assertTrue(m.state.value.done)
    }

    // Backlog: the verifier lived only in the remembered model. Killing the app behind the
    // Custom Tab lost it; a model rebuilt from the saved slot must still redeem the redirect.
    @Test
    fun `an SSO step-up started before the app was killed is redeemed by the rebuilt model`() {
        f.auth.authInfo = AuthInfo(oidc = OidcProvider(label = "Pocket ID"))
        val req = StepUpRequired(setOf(StepUpMethod.Oidc), false)
        val slot = StepUpSsoSlot.inMemory()
        val before = StepUpModel(f.apis, req, scope, 36, slot)
        val url = before.oidcUrl("to.schauer.schautrack:/oidc-done")
        val state = url.toHttpUrl().queryParameter("state")!!
        val challenge = url.toHttpUrl().queryParameter("code_challenge")

        val after = StepUpModel(f.apis, req, scope, 36, slot) // the process died; only the slot is left
        assertTrue(after.awaitingOidc)
        after.oidcRedirect(OidcRedirect("abc", null, state))
        val args = f.auth.calls("oidcExchange").single().args
        assertEquals("abc", args[0])
        assertEquals("the verifier that matches the challenge sent", challenge, to.schauer.schautrack.data.auth.Pkce.challengeOf(args[1] as String))
        assertTrue(after.state.value.done)
        assertEquals("a redeemed verifier is not kept", null, slot.load())
    }
}
