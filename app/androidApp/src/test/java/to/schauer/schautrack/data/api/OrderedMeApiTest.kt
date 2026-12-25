package to.schauer.schautrack.data.api

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.fakes.fakeMe

/**
 * Backlog (SSE/echo robustness): `GET /me` and the PATCH echoes answer in any order, and each
 * caller hands its answer to the shell's `me` on arrival. A GET that started before a save
 * and answered after its echo put the old value back on screen.
 */
class OrderedMeApiTest {
    /** Each call waits for the test to answer it, in whatever order the test chooses. */
    private class Gated : MeApi {
        val gets = ArrayDeque<CompletableDeferred<Me>>()
        val patches = ArrayDeque<CompletableDeferred<Me>>()
        override suspend fun me(): Me = CompletableDeferred<Me>().also { gets.addLast(it) }.await()
        override suspend fun patch(p: MePatch): Me = CompletableDeferred<Me>().also { patches.addLast(it) }.await()
    }

    private fun me(unit: String) = fakeMe().let { it.copy(user = it.user.copy(weightUnit = unit)) }

    @Test
    fun `a GET that started before a save cannot overwrite the save's echo`() = runTest(UnconfinedTestDispatcher()) {
        val inner = Gated()
        val api = OrderedMeApi(inner)
        val get = async { api.me() }
        val save = async { api.patch(MePatch()) }
        inner.patches.removeFirst().complete(me("lb")) // the save lands first
        inner.gets.removeFirst().complete(me("kg")) // the GET answers with the state before it
        assertEquals("lb", save.await().user.weightUnit)
        assertEquals("the stale GET must hand back the newer echo", "lb", get.await().user.weightUnit)
    }

    @Test
    fun `of two GETs the one that started later wins, whatever the order they answer in`() = runTest(UnconfinedTestDispatcher()) {
        val inner = Gated()
        val api = OrderedMeApi(inner)
        val older = async { api.me() }
        val newer = async { api.me() }
        val olderCall = inner.gets.removeFirst()
        inner.gets.removeFirst().complete(me("lb"))
        olderCall.complete(me("kg"))
        assertEquals("lb", newer.await().user.weightUnit)
        assertEquals("lb", older.await().user.weightUnit)
    }

    @Test
    fun `a GET that started after the echo is taken as is`() = runTest(UnconfinedTestDispatcher()) {
        val inner = Gated()
        val api = OrderedMeApi(inner)
        val save = async { api.patch(MePatch()) }
        inner.patches.removeFirst().complete(me("lb"))
        save.await()
        val get = async { api.me() }
        inner.gets.removeFirst().complete(me("st")) // changed on another device since
        assertEquals("st", get.await().user.weightUnit)
    }
}
