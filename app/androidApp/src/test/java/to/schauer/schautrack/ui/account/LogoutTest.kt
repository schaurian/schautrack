package to.schauer.schautrack.ui.account

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.resources.Res
import to.schauer.schautrack.resources.auth__deleteaccount_accountdeletedsuccess
import to.schauer.schautrack.resources.session_ended
import to.schauer.schautrack.resources.signout_token_not_revoked
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.ui.FakeStore
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.settings.HomeViewModel

/** Test 8: Account → Log out revokes this device's token on the server BEFORE the device forgets it. */
class LogoutTest {
    @get:Rule val main = MainDispatcherRule()

    @Test
    fun `logout revokes the token before clearing the store`() {
        val f = FakeApis()
        val tokenId = f.me.me.token.id
        var revokesWhenCleared = -1
        val store = object : FakeStoreProbe() {
            override fun clear() {
                revokesWhenCleared = f.auth.calls("revokeToken").size
                super.clear()
            }
        }
        store.saved = Session("https://s.example", "stk_x", tokenId, "ana@example.org", "schautrack.sid=a")
        val vm = HomeViewModel(f.apis, store)
        vm.signOut()
        assertEquals("revoked before the store was cleared", 1, revokesWhenCleared)
        assertEquals(listOf<Any?>(tokenId), f.auth.calls("revokeToken").single().args)
        assertEquals(1, f.account.calls("logout").size)
        assertTrue(store.cleared)
        assertTrue(vm.state.value.signedOut)
    }

    @Test
    fun `a deleted account signs out with the web's account-deleted note`() {
        val f = FakeApis()
        val store = FakeStoreProbe()
        store.saved = Session("https://s.example", "stk_x", f.me.me.token.id, "ana@example.org", "schautrack.sid=a")
        val vm = HomeViewModel(f.apis, store)
        vm.accountDeleted()
        assertTrue(store.cleared)
        assertTrue(vm.state.value.signedOut)
        assertEquals(Res.string.auth__deleteaccount_accountdeletedsuccess, vm.state.value.signOutNote)
    }

    // Backlog 16: the sign-out and session notices were English in every language.
    @Test
    fun `a token that could not be revoked signs out with the translated notice`() {
        val f = FakeApis()
        f.auth.failNext(java.io.IOException("offline"))
        val store = FakeStoreProbe()
        store.saved = Session("https://s.example", "stk_x", f.me.me.token.id, "ana@example.org", "schautrack.sid=a")
        val vm = HomeViewModel(f.apis, store)
        vm.signOut()
        assertTrue(vm.state.value.signedOut)
        assertEquals(Res.string.signout_token_not_revoked, vm.state.value.signOutNote)
    }

    @Test
    fun `an ended session signs out with the translated notice`() {
        val f = FakeApis()
        val store = FakeStoreProbe()
        store.saved = Session("https://s.example", "stk_x", f.me.me.token.id, "ana@example.org", "schautrack.sid=a")
        val vm = HomeViewModel(f.apis, store)
        vm.expired()
        assertTrue(store.cleared)
        assertEquals(Res.string.session_ended, vm.state.value.signOutNote)
    }
}

/** [FakeStore] is final; this open twin lets the test observe the moment of [clear]. */
open class FakeStoreProbe : to.schauer.schautrack.data.SessionStore {
    private val inner = FakeStore()
    var saved: Session?
        get() = inner.saved
        set(v) { inner.saved = v }
    val cleared: Boolean get() = inner.cleared
    override var serverUrl: String by inner::serverUrl
    override var themePref: String by inner::themePref
    override var darkBase: String by inner::darkBase
    override var appLanguage: String? by inner::appLanguage
    override var lastScopes: List<String> by inner::lastScopes
    override fun load(): Session? = inner.load()
    override fun save(session: Session) = inner.save(session)
    override fun clear() = inner.clear()
}
