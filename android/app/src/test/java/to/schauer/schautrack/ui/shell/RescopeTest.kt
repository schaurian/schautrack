package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.fakes.FakeMeApi
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.ScopeInfo
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.FakeStore
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.login.LoginViewModel
import to.schauer.schautrack.ui.settings.Gate
import to.schauer.schautrack.ui.settings.HomeViewModel

class RescopeTest {
    @get:Rule val main = MainDispatcherRule()

    private val parityCatalogue = TokenList(
        scopes = listOf(
            "entries:read", "entries:write", "weight:read", "weight:write", "todos:read", "todos:write",
            "foods:read", "foods:write", "notes:read", "notes:write", "plan:read", "plan:write",
            "links:read", "links:write", "settings:read", "settings:write", "ai:estimate",
        ).map { ScopeInfo(it) },
    )
    private val allAppScopes = listOf(
        "entries:write", "weight:write", "todos:write", "foods:write", "notes:write",
        "plan:write", "links:write", "settings:write", "ai:estimate",
    )

    private fun apisWithScopes(scopes: List<String>, catalogue: TokenList = parityCatalogue): FakeApis {
        val f = FakeApis()
        f.me.me = fakeMe().let { it.copy(token = it.token.copy(scopes = scopes)) }
        f.account.tokenList = catalogue
        return f
    }

    @Test
    fun `a token without todos write must sign in again`() {
        val f = apisWithScopes(allAppScopes - "todos:write")
        val vm = HomeViewModel(f.apis, FakeStore())
        val gate = vm.state.value.gate
        assertTrue("gate was $gate", gate is Gate.RescopeRequired)
        assertEquals(listOf("todos:write"), (gate as Gate.RescopeRequired).missing)
    }

    @Test
    fun `a token with every offered scope is ready and the scopes are remembered`() {
        val f = apisWithScopes(allAppScopes)
        val store = FakeStore()
        val vm = HomeViewModel(f.apis, store)
        assertEquals(Gate.Ready, vm.state.value.gate)
        assertEquals(allAppScopes, store.lastScopes)
    }

    @Test
    fun `scopes the server catalogue does not offer are not required`() {
        // A server without plan:write / links:write (pre-parity) and no ai:estimate.
        val old = TokenList(scopes = listOf("entries:write", "weight:write", "todos:write", "foods:write", "notes:write", "plan:read", "links:read", "settings:write").map { ScopeInfo(it) })
        val f = apisWithScopes(listOf("entries:write", "weight:write", "todos:write", "foods:write", "notes:write", "plan:read", "links:read", "settings:write"), old)
        assertEquals(Gate.Ready, HomeViewModel(f.apis, FakeStore()).state.value.gate)
        assertEquals(emptyList<String>(), missingScopes(listOf("links:write"), setOf("links:read")))
    }

    @Test
    fun `an unreadable catalogue does not prompt`() {
        val f = apisWithScopes(listOf("entries:write"))
        f.account.failNext(ApiException(401, null, "expired"))
        assertEquals(Gate.Ready, HomeViewModel(f.apis, FakeStore()).state.value.gate)
    }

    @Test
    fun `later skips the prompt for this session`() {
        val f = apisWithScopes(listOf("entries:write"))
        val vm = HomeViewModel(f.apis, FakeStore())
        vm.skipRescope()
        assertEquals(Gate.Ready, vm.state.value.gate)
        vm.load()
        assertEquals(Gate.Ready, vm.state.value.gate)
    }

    @Test
    fun `signing in again revokes the old token before minting the new one`() {
        val auth = FakeAuthApi()
        val store = FakeStore()
        val login = LoginViewModel(
            store = store,
            authFactory = { RevokeThenMintAuth(auth, oldTokenId = 42) },
            apiFactory = { _, _ -> FakeMeApi() },
            normalizeUrl = { it },
            cleartextAllowed = { false },
            tokenName = "Android app (test)",
        )
        login.onServer("https://staging.schautrack.com")
        login.onEmail("ana@example.org")
        login.onPassword("pw")
        login.submit()

        assertNotNull("signed in", login.state.value.signedIn)
        val order = auth.calls.map { it.name }.filter { it == "revokeToken" || it == "mintToken" }
        assertEquals(listOf("revokeToken", "mintToken"), order)
        assertEquals(listOf<Any?>(42L), auth.calls("revokeToken").single().args)
        assertEquals(auth.minted.id, store.saved?.tokenId)
    }

    @Test
    fun `an old token already gone still lets the new one be minted`() = runBlocking {
        val auth = FakeAuthApi()
        auth.failNext(ApiException(404, null, "not found"))
        val minted = RevokeThenMintAuth(auth, 42).mintToken("x")
        assertEquals(auth.minted, minted)
    }
}
