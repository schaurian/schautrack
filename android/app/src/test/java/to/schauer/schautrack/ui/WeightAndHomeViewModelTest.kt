package to.schauer.schautrack.ui

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.Weight
import to.schauer.schautrack.ui.settings.HomeViewModel
import to.schauer.schautrack.ui.weight.WeightViewModel
import java.time.LocalDate

class WeightAndHomeViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val today = LocalDate.parse("2026-12-06")

    @Test
    fun `parseWeight accepts comma decimals and rejects nonsense`() {
        assertEquals(72.5, WeightViewModel.parseWeight("72,5")!!, 0.0)
        assertEquals(180.0, WeightViewModel.parseWeight(" 180 ")!!, 0.0)
        assertNull(WeightViewModel.parseWeight("0"))
        assertNull(WeightViewModel.parseWeight("-3"))
        assertNull(WeightViewModel.parseWeight("abc"))
    }

    @Test
    fun `saving a weight puts it on the chosen day and replaces that day's reading`() {
        val api = FakeApi().apply { weights += Weight("2026-12-05", 80.0); weights += Weight("2026-12-06", 79.0) }
        val vm = WeightViewModel(api, "kg", today)
        vm.onInput("78,6")
        vm.save()
        assertEquals(listOf("2026-12-06" to 78.6, "2026-12-05" to 80.0), vm.state.value.readings.map { it.date to it.weight })
        assertEquals("", vm.state.value.input)

        vm.onDate(today.minusDays(3))
        vm.onInput("81")
        vm.save()
        assertEquals("2026-12-03", vm.state.value.readings.last().date)
    }

    @Test
    fun `weight cannot be logged for a future day`() {
        val vm = WeightViewModel(FakeApi(), "kg", today)
        vm.onDate(today.plusDays(1))
        assertEquals(today, vm.state.value.inputDate)
    }

    @Test
    fun `settings save sends only what changed, and an emptied goal clears it`() {
        val api = FakeApi()
        val vm = HomeViewModel(api, revoke = { true }, clearLocal = {})
        val f = vm.state.value.form
        assertEquals("2000", f.goal)

        vm.onForm(f.copy(goal = "", weightUnit = "lb"))
        vm.saveSettings()

        assertEquals(
            JsonObject(mapOf("daily_goal" to JsonNull, "weight_unit" to JsonPrimitive("lb"))),
            api.settingsPatches.single(),
        )
    }

    @Test
    fun `settings with nothing changed are not sent`() {
        val api = FakeApi()
        val vm = HomeViewModel(api, revoke = { true }, clearLocal = {})
        vm.saveSettings()
        assertTrue(api.settingsPatches.isEmpty())
        vm.onForm(vm.state.value.form.copy(goal = "1800"))
        vm.saveSettings()
        assertEquals(JsonObject(mapOf("daily_goal" to JsonPrimitive(1800))), api.settingsPatches.single())
    }

    @Test
    fun `sign-out clears local state and says so when the token could not be revoked`() {
        var cleared = false
        val vm = HomeViewModel(FakeApi(), revoke = { false }, clearLocal = { cleared = true })
        vm.signOut()
        assertTrue(cleared)
        assertTrue(vm.state.value.signedOut)
        assertNotNull(vm.state.value.signOutNote)
    }

    @Test
    fun `sign-out after a successful revoke has no warning`() {
        val vm = HomeViewModel(FakeApi(), revoke = { true }, clearLocal = {})
        vm.signOut()
        assertTrue(vm.state.value.signedOut)
        assertNull(vm.state.value.signOutNote)
    }
}
