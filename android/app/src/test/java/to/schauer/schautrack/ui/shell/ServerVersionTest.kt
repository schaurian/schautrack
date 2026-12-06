package to.schauer.schautrack.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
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
