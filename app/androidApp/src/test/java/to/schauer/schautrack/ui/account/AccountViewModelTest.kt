package to.schauer.schautrack.ui.account

import to.schauer.schautrack.resources.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import okhttp3.HttpUrl.Companion.toHttpUrl
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.auth.Pkce
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.ApiToken
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.ui.FakeStore
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.shell.OidcRedirect

class AccountViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val f = FakeApis()
    private val store = FakeStore().apply { saved = Session("https://s.example", "stk_x", 42, "ana@example.org", "schautrack.sid=a") }
    private val stepUps = mutableListOf<StepUpRequired>()

    /** The shell's step-up sheet, played as "the user confirms every time" (bounded, so a loop shows as extra calls). */
    private fun vm() = AccountViewModel(f.apis, store, ownTokenId = 42, requestStepUp = { req, retry ->
        stepUps += req
        if (stepUps.size < 5) retry()
    })

    private fun stepUp() = StepUpRequired(setOf(StepUpMethod.Password), totpRequired = true)

    // Test 1: a step-up asks once and retries the call once.
    @Test
    fun `step-up retries the password change exactly once`() {
        val vm = vm()
        f.account.failNext(stepUp())
        vm.changePassword("correct horse battery", "correct horse battery")
        assertEquals(2, f.account.calls("changePassword").size)
        assertEquals(1, stepUps.size)
        assertEquals(false, vm.state.value.message?.isError)
        assertNull(vm.state.value.busy)
    }

    @Test
    fun `a second step-up after the retry is an error and does not loop`() {
        val vm = vm()
        f.account.failNext(stepUp())
        f.account.failNext(stepUp())
        vm.changePassword("correct horse battery", "correct horse battery")
        assertEquals("original call plus one retry", 2, f.account.calls("changePassword").size)
        assertEquals(1, stepUps.size)
        assertEquals(true, vm.state.value.message?.isError)
        assertNull(vm.state.value.busy)
    }

    @Test
    fun `the step-up form for a password+TOTP 403 shows both fields`() {
        val form = StepUpForm.of(stepUp(), sdkInt = 36, oidc = null)
        assertTrue(form.password)
        assertTrue(form.totp)
        assertFalse(form.passkey)
        assertFalse(form.oidc)
    }

    @Test
    fun `mismatched passwords never reach the server or step-up`() {
        val vm = vm()
        vm.changePassword("correct horse battery", "something else")
        assertTrue(f.account.calls("changePassword").isEmpty())
        assertTrue(stepUps.isEmpty())
    }

    // Test 2: the one-time token secret is dropped when the sheet closes.
    @Test
    fun `created token is cleared from state when the sheet closes`() {
        val vm = vm()
        vm.open(AccountSheet.Tokens)
        vm.createToken("script", listOf("entries:read"), 30)
        assertEquals("stk_created", vm.state.value.freshToken)
        vm.close()
        assertNull(vm.state.value.freshToken)
        vm.open(AccountSheet.Tokens)
        assertNull(vm.state.value.freshToken)
    }

    // Test 3: this device's own token cannot be revoked here.
    @Test
    fun `revoking this device's token is not offered`() {
        f.account.tokenList = TokenList(tokens = listOf(ApiToken(42, "Android app"), ApiToken(43, "script")))
        val vm = vm()
        vm.open(AccountSheet.Tokens)
        assertFalse(vm.canRevoke(42))
        assertTrue(vm.canRevoke(43))
        vm.revokeToken(42)
        assertTrue(f.account.calls("deleteToken").isEmpty())
        vm.revokeToken(43)
        assertEquals(listOf<Any?>(43L), f.account.calls("deleteToken").single().args)
    }

    // Test 4: dry run first; the real import only after the confirmation.
    @Test
    fun `import runs a dry run first and the real import only after confirm`() {
        val vm = vm()
        var opened = 0
        vm.importChosen("export.json") { opened++; "{}".encodeToByteArray() }
        assertEquals(listOf<Any?>(true), f.account.calls("import").map { it.args.single() })
        assertEquals(true, vm.state.value.importReport?.dryRun)
        vm.importConfirmed()
        assertEquals(listOf<Any?>(true, false), f.account.calls("import").map { it.args.single() })
        assertEquals("each call reads the file afresh", 2, opened)
    }

    @Test
    fun `no real import without a dry-run report`() {
        val vm = vm()
        vm.importConfirmed()
        assertTrue(f.account.calls("import").isEmpty())
        // A file was chosen but its dry run failed: still no real import.
        f.account.failNext(to.schauer.schautrack.data.ApiException(400, null, "bad file"))
        vm.importChosen("broken.json") { "{".encodeToByteArray() }
        vm.importConfirmed()
        assertEquals("only the failed dry run", listOf<Any?>(true), f.account.calls("import").map { it.args.single() })
    }

    // Test 5: deleting the account forgets the session on this device.
    @Test
    fun `delete account clears the store after the server deleted it`() {
        val vm = vm()
        vm.deleteAccount()
        assertEquals(1, f.account.calls("deleteAccount").size)
        assertTrue(store.cleared)
        assertNull(store.load())
        assertTrue(vm.state.value.deleted)
    }

    @Test
    fun `delete account makes no further API call whose 401 would sign out as session ended`() {
        val vm = vm()
        val before = f.me.calls("me").size
        vm.deleteAccount()
        assertTrue(vm.state.value.deleted)
        assertEquals(before, f.me.calls("me").size)
    }

    @Test
    fun `a failed delete keeps the session`() {
        val vm = vm()
        f.account.failNext(to.schauer.schautrack.data.ApiException(500, null, "boom"))
        vm.deleteAccount()
        assertFalse(store.cleared)
        assertNotNull(store.load())
        assertFalse(vm.state.value.deleted)
    }

    @Test
    fun `a toasted page message does not reappear in a sheet opened later`() {
        val vm = vm()
        vm.exportHandled(saved = true)
        assertEquals(to.schauer.schautrack.resources.Res.string.export_saved, vm.state.value.message?.res)
        vm.messageShown()
        assertNull(vm.state.value.message)
        vm.open(AccountSheet.Import)
        assertNull(vm.state.value.message)
    }

    // Test 7: the Administration group only for admins.
    @Test
    fun `admin group hidden for non-admins and shown for admins`() {
        val s = f.account.settings
        assertFalse(AccountGroup.Admin in accountGroups(s.copy(isAdmin = false)))
        assertTrue(AccountGroup.Admin in accountGroups(s.copy(isAdmin = true)))
        assertFalse(AccountGroup.Security in accountGroups(s.copy(user = s.user.copy(authMethod = "oidc"))))
    }

    // Review round 1 (sso-link-once): the link handoff redeems one redirect with its own verifier, once.
    @Test
    fun `sso link exchanges one redirect with its verifier and ignores a second`() {
        val vm = vm()
        val start = vm.ssoLinkUrl("to.schauer.schautrack:/oidc-done").toHttpUrl()
        assertEquals("link", start.queryParameter("purpose"))
        val challenge = start.queryParameter("code_challenge")!!
        val state = start.queryParameter("state")!!
        // Review finding 22: a forged redirect (another state) is ignored and spends nothing.
        vm.ssoRedirect(OidcRedirect(code = "forged", error = null, state = "forged-state-forged-state"))
        vm.ssoRedirect(OidcRedirect(code = null, error = "access_denied", state = null))
        assertTrue(f.auth.calls("oidcExchange").isEmpty())
        vm.ssoRedirect(OidcRedirect(code = "code-one", error = null, state = state))
        val ex = f.auth.calls("oidcExchange")
        assertEquals(1, ex.size)
        assertEquals("code-one", ex[0].args[0])
        assertEquals(challenge, Pkce.challengeOf(ex[0].args[1] as String))

        vm.ssoRedirect(OidcRedirect(code = "code-two", error = null, state = state))
        assertEquals("a second redirect must not be exchanged", 1, f.auth.calls("oidcExchange").size)
    }

    // Backlog 6 (#879): the server wants a fresh step-up before it spends a link code; the app linked outside the runner.
    @Test
    fun `sso link steps up before the Custom Tab opens`() {
        val vm = vm()
        f.account.failNext(stepUp())
        vm.ssoLink("to.schauer.schautrack:/oidc-done")
        assertEquals("the gate is asked once, then again after the step-up", 2, f.account.calls("oidcLinkBegin").size)
        assertEquals(1, stepUps.size)
        val url = vm.state.value.openUrl!!.toHttpUrl()
        assertEquals("link", url.queryParameter("purpose"))
        assertTrue(vm.awaitingSso)
        assertNull(vm.state.value.message)
        vm.urlOpened()
        assertNull(vm.state.value.openUrl)
    }

    @Test
    fun `a dismissed step-up opens no tab and shows no link failure`() {
        val vm = AccountViewModel(f.apis, store, ownTokenId = 42, requestStepUp = { req, _ -> stepUps += req })
        f.account.failNext(stepUp())
        vm.ssoLink("to.schauer.schautrack:/oidc-done")
        assertEquals(1, stepUps.size)
        assertNull(vm.state.value.openUrl)
        assertFalse(vm.awaitingSso)
        assertNull(vm.state.value.busy)
        assertNull(vm.state.value.message)
    }

    @Test
    fun `a link code refused for step-up is redeemed again after the step-up`() {
        val vm = vm()
        vm.ssoLink("to.schauer.schautrack:/oidc-done")
        val state = vm.state.value.openUrl!!.toHttpUrl().queryParameter("state")!!
        f.auth.failNext(stepUp())
        vm.ssoRedirect(OidcRedirect(code = "code-one", error = null, state = state))
        val ex = f.auth.calls("oidcExchange")
        assertEquals(2, ex.size)
        assertEquals("the same, unspent code", listOf("code-one", "code-one"), ex.map { it.args[0] })
        assertEquals(1, stepUps.size)
        assertEquals(false, vm.state.value.message?.isError)
        assertEquals(Res.string.settings__oidc_success_oidc_linked, vm.state.value.message?.res)
        assertNull(vm.state.value.busy)
    }

    @Test
    fun `a second step-up on the link exchange is an error and does not loop`() {
        val vm = vm()
        vm.ssoLink("to.schauer.schautrack:/oidc-done")
        val state = vm.state.value.openUrl!!.toHttpUrl().queryParameter("state")!!
        f.auth.failNext(stepUp())
        f.auth.failNext(stepUp())
        vm.ssoRedirect(OidcRedirect(code = "code-one", error = null, state = state))
        assertEquals(2, f.auth.calls("oidcExchange").size)
        assertEquals(1, stepUps.size)
        assertEquals(true, vm.state.value.message?.isError)
        assertEquals(Res.string.settings__oidc_errors_oidc_link_failed, vm.state.value.message?.res)
        assertNull(vm.state.value.busy)
    }

    // Backlog 16: a failed token list looked like "no tokens yet".
    @Test
    fun `a token list that fails to load shows an error, and a retry loads it`() {
        f.account.tokenList = TokenList(tokens = listOf(ApiToken(43, "script")))
        val vm = vm()
        f.account.failNext(ApiException(500, null, "The server answered 500."))
        vm.open(AccountSheet.Tokens)
        assertNull("no empty list in place of the error", vm.state.value.tokens)
        assertEquals("The server answered 500.", vm.state.value.tokensError)
        vm.loadTokens()
        assertNull(vm.state.value.tokensError)
        assertEquals(listOf(43L), vm.state.value.tokens?.tokens?.map { it.id })
    }

    // Sweep APP-25: Account read its settings once per session; a change made on the web never showed.
    @Test
    fun `Account re-reads its settings when shown again`() {
        val vm = vm()
        vm.onShown()
        assertEquals(1, f.account.calls("settings").size)
        vm.onShown()
        assertEquals(2, f.account.calls("settings").size)
    }
}
