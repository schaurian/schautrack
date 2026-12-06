package to.schauer.schautrack.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.MIN_SERVER_VERSION
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.FakeStore
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.settings.Gate
import to.schauer.schautrack.ui.settings.HomeViewModel

class ServerVersionTest {
    @get:Rule val main = MainDispatcherRule()
    private val logged = mutableListOf<String>()
    private fun check(found: String) = checkServerVersion(found, "3.0.0") { logged += it }

    @Test
    fun `an older server is too old`() {
        assertEquals(VersionCheck.ServerTooOld(found = "2.9.1", needed = "3.0.0"), check("2.9.1"))
        assertEquals(VersionCheck.ServerTooOld("2.10.9", "3.0.0"), check("2.10.9"))
    }

    @Test
    fun `the minimum and later pass, pre-release suffixes count by their numbers`() {
        assertEquals(VersionCheck.Ok, check("3.0.0"))
        assertEquals(VersionCheck.Ok, check("3.1.0-rc1"))
        assertEquals(VersionCheck.Ok, check("v3.0.1"))
        assertEquals(VersionCheck.Ok, check("10.0.0"))
        assertTrue(logged.isEmpty())
    }

    // Review round 1: the real boundary (MIN_SERVER_VERSION 2.9.2 vs the v2.9.1 tag) differs in the patch only.
    @Test
    fun `minor and patch parts count`() {
        val logged = mutableListOf<String>()
        assertEquals(VersionCheck.ServerTooOld("2.9.1", "2.9.2"), checkServerVersion("2.9.1", "2.9.2") { logged += it })
        assertEquals(VersionCheck.Ok, checkServerVersion("2.9.2", "2.9.2") { logged += it })
        assertEquals(VersionCheck.Ok, checkServerVersion("2.9.10", "2.9.2") { logged += it })
        assertEquals(VersionCheck.ServerTooOld("2.8.9", "2.9.2"), checkServerVersion("2.8.9", "2.9.2") { logged += it })
        assertEquals(VersionCheck.ServerTooOld("2.9.1", MIN_SERVER_VERSION), checkServerVersion("2.9.1", MIN_SERVER_VERSION) { logged += it })
        assertTrue(logged.isEmpty())
    }

    // Single trunk (#742): every merge to main deploys a staging build whose version is `sha-<8 hex>`.
    // There is no release before launch, so the app must accept it.
    @Test
    fun `the main-branch staging build passes the gate`() {
        assertEquals(VersionCheck.Ok, checkServerVersion("sha-0123abcd", MIN_SERVER_VERSION) { logged += it })
        assertEquals(1, logged.size)
    }

    @Test
    fun `an unparseable version passes and is logged`() {
        assertEquals(VersionCheck.Ok, check("dev"))
        assertEquals(VersionCheck.Ok, check(""))
        assertEquals(2, logged.size)
    }

    @Test
    fun `the shell gate shows server too old before the re-scope check`() {
        val f = FakeApis()
        f.me.me = fakeMe().let { it.copy(server = it.server.copy(version = "2.9.1")) }
        val vm = HomeViewModel(f.apis, FakeStore(), minServerVersion = "3.0.0")
        assertEquals(Gate.ServerTooOld("2.9.1", "3.0.0"), vm.state.value.gate)
        assertTrue("no catalogue fetch on a too-old server", f.account.calls("tokens").isEmpty())
    }
}
