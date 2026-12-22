package to.schauer.schautrack.ui.weight

import to.schauer.schautrack.data.model.ServerEvent
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.fakes.FakeWeightApi
import to.schauer.schautrack.ui.MainDispatcherRule
import kotlinx.datetime.LocalDate

/** The old Weight tab's list and delete cases (WeightAndHomeViewModelTest), now Plan → History. */
@OptIn(ExperimentalCoroutinesApi::class)
class WeightHistoryViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private fun api() = FakeWeightApi().apply {
        weights += Weight("2026-12-04", 80.5)
        weights += Weight("2026-12-06", 79.0, bodyFat = 21.0)
        weights += Weight("2026-12-05", 80.0)
    }

    @Test
    fun `loads up to 120 readings of the own account, newest first`() = runTest {
        val api = api()
        val vm = WeightHistoryViewModel(api)
        runCurrent()
        assertEquals(listOf(null, 120), api.calls("list").single().args)
        assertEquals(listOf("2026-12-06", "2026-12-05", "2026-12-04"), vm.state.value.readings.map { it.date })
    }

    // Sweep APP-21: the list loaded once per session, so a weight logged since never showed.
    @Test
    fun `every later show and a resync or own weight change re-read the list`() = runTest {
        val api = api()
        val vm = WeightHistoryViewModel(api)
        vm.onShown()
        runCurrent()
        assertEquals(1, api.calls("list").size)

        api.weights += Weight("2026-12-07", 78.5)
        vm.onShown()
        runCurrent()
        assertEquals("2026-12-07", vm.state.value.readings.first().date)

        vm.onEvent(ServerEvent("entry-change", 99), userId = 7)
        runCurrent()
        assertEquals("a friend's change does not reload", 2, api.calls("list").size)
        vm.onEvent(ServerEvent("entry-change", 7), userId = 7)
        vm.onEvent(ServerEvent.Resync, userId = 7)
        runCurrent()
        assertEquals(4, api.calls("list").size)
    }

    @Test
    fun `delete asks first, removes only that day and tells the plan`() = runTest {
        val api = api()
        var changed = 0
        val vm = WeightHistoryViewModel(api) { changed++ }
        runCurrent()
        vm.askDelete(vm.state.value.readings[1])
        assertEquals(0, api.calls("delete").size)
        vm.confirmDelete()
        runCurrent()
        assertEquals(listOf<Any?>(LocalDate.parse("2026-12-05")), api.calls("delete").single().args)
        assertEquals(listOf("2026-12-06", "2026-12-04"), vm.state.value.readings.map { it.date })
        assertEquals(1, changed)
        assertNull(vm.state.value.confirmDelete)
    }

    @Test
    fun `a failed delete keeps the reading and shows the error`() = runTest {
        val api = api()
        var changed = 0
        val vm = WeightHistoryViewModel(api) { changed++ }
        runCurrent()
        api.failNext(ApiException(500, null, "nope"))
        vm.askDelete(vm.state.value.readings[0])
        vm.confirmDelete()
        runCurrent()
        assertEquals(3, vm.state.value.readings.size)
        assertEquals("nope", vm.state.value.error)
        assertEquals(0, changed)
    }
}
