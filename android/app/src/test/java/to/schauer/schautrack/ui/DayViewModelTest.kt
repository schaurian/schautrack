package to.schauer.schautrack.ui

import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Entry
import to.schauer.schautrack.data.Estimate
import to.schauer.schautrack.data.Fixtures
import to.schauer.schautrack.data.MacroKind
import to.schauer.schautrack.data.Macros
import to.schauer.schautrack.ui.day.DayViewModel
import java.time.LocalDate

class DayViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    // The server says it is 2030-01-15 in the account's zone; the device clock (which is not) is irrelevant.
    private val api = FakeApi(Fixtures.meObject(today = "2030-01-15")).apply {
        entries += Entry(1, "2030-01-15", 400, "Oats", macros = Macros(protein = 12))
        entries += Entry(2, "2030-01-15", 600, "Pasta", macros = Macros(protein = 20, carbs = 80))
        entries += Entry(3, "2030-01-14", 900, "Pizza")
    }

    @Test
    fun `opens on the server's today with totals against the goal`() {
        val vm = DayViewModel(api, api.me)
        val s = vm.state.value
        assertEquals(LocalDate.parse("2030-01-15"), s.date)
        assertEquals(1000, s.totals.calories)
        assertEquals(mapOf(MacroKind.Protein to 32, MacroKind.Carbs to 80), s.totals.macros)
        assertEquals(2000, s.goal)
        assertFalse(s.loading)
    }

    @Test
    fun `day navigation loads the other day`() {
        val vm = DayViewModel(api, api.me)
        vm.previousDay()
        assertEquals("2030-01-14", api.dayQueries.last().first)
        assertEquals(900, vm.state.value.totals.calories)
        vm.goToToday()
        assertEquals(1000, vm.state.value.totals.calories)
    }

    @Test
    fun `a failed create keeps the editor open and retries with the same idempotency key`() {
        val vm = DayViewModel(api, api.me)
        vm.openNew()
        vm.onForm(vm.state.value.editor!!.form.copy(name = "Apple", calories = "95"))
        api.failNext = ApiException(0, null, "Could not reach the server: timeout")

        vm.save()
        assertEquals("Could not reach the server: timeout", vm.state.value.editor?.error)

        vm.save()
        assertNull(vm.state.value.editor)
        assertEquals(2, api.created.size)
        assertEquals(api.created[0].second, api.created[1].second)
        assertEquals(JsonPrimitive("2030-01-15"), api.created[1].first["date"])
        assertEquals(1095, vm.state.value.totals.calories) // reloaded after save
    }

    @Test
    fun `a new entry gets a fresh idempotency key`() {
        val vm = DayViewModel(api, api.me)
        vm.openNew(); vm.onForm(vm.state.value.editor!!.form.copy(calories = "10")); vm.save()
        vm.openNew(); vm.onForm(vm.state.value.editor!!.form.copy(calories = "10")); vm.save()
        assertEquals(2, api.created.map { it.second }.toSet().size)
    }

    @Test
    fun `entry created on a past day is dated that day`() {
        val vm = DayViewModel(api, api.me)
        vm.previousDay()
        vm.openNew(); vm.onForm(vm.state.value.editor!!.form.copy(calories = "100")); vm.save()
        assertEquals(JsonPrimitive("2030-01-14"), api.created.single().first["date"])
    }

    @Test
    fun `editing sends only the changed field`() {
        val vm = DayViewModel(api, api.me)
        vm.openEdit(api.entries[0])
        vm.onForm(vm.state.value.editor!!.form.copy(calories = "450"))
        vm.save()
        assertEquals(1L to kotlinx.serialization.json.JsonObject(mapOf("calories" to JsonPrimitive(450))), api.patches.single())
    }

    @Test
    fun `invalid form is not sent`() {
        val vm = DayViewModel(api, api.me)
        vm.openNew()
        vm.save()
        assertNotNull(vm.state.value.editor?.error)
        assertTrue(api.created.isEmpty())
    }

    @Test
    fun `delete removes the entry and reloads`() {
        val vm = DayViewModel(api, api.me)
        vm.delete(api.entries.first { it.id == 2L })
        assertEquals(400, vm.state.value.totals.calories)
    }

    @Test
    fun `AI estimate pre-fills the editor`() {
        api.estimateResult = Estimate("Soup", 320, "high", mapOf(MacroKind.Protein to 12))
        val vm = DayViewModel(api, api.me)
        assertTrue(vm.state.value.aiAvailable)
        vm.estimate("data:image/jpeg;base64,AA")
        val ed = vm.state.value.editor!!
        assertEquals("Soup", ed.form.name)
        assertEquals("320", ed.form.calories)
        assertEquals("12", ed.form.macro(MacroKind.Protein))
        assertEquals("high", ed.confidence)
        assertFalse(ed.estimating)
    }

    @Test
    fun `AI is offered only when the server has it and the token may use it`() {
        assertFalse(DayViewModel(api, Fixtures.meObject(ai = false)).state.value.aiAvailable)
        val noScope = Fixtures.meObject().let { it.copy(token = it.token.copy(scopes = listOf("entries:write"))) }
        assertFalse(DayViewModel(api, noScope).state.value.aiAvailable)
    }

    @Test
    fun `a friend's day is read-only and queried with their user id`() {
        val vm = DayViewModel(api, api.me, user = 9)
        assertEquals(9L, api.dayQueries.last().second)
        assertTrue(vm.state.value.readOnly)
        assertNull(vm.state.value.goal)
        vm.openNew()
        vm.openEdit(api.entries[0])
        assertNull(vm.state.value.editor)
        assertFalse(vm.state.value.aiAvailable)
    }

    @Test
    fun `401 signals that the session ended`() {
        var expired = false
        api.failNext = ApiException(401, null, "revoked")
        DayViewModel(api, api.me, onUnauthorized = { expired = true })
        assertTrue(expired)
    }
}
