package to.schauer.schautrack.ui.settings

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.InvalidParam
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.encodeBody
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.data.model.MacroSet
import to.schauer.schautrack.data.model.MeUser
import to.schauer.schautrack.ui.settings.sections.GoalsForm
import to.schauer.schautrack.ui.settings.sections.GoalsViewModel
import to.schauer.schautrack.ui.settings.sections.goalsPatch

@OptIn(ExperimentalCoroutinesApi::class)
class GoalsViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private fun body(api: FakeMeApi, i: Int = 0): String = encodeBody(api.calls("patch")[i].args[0] as MePatch)

    private fun Me.withUser(f: (to.schauer.schautrack.data.model.MeUser) -> to.schauer.schautrack.data.model.MeUser) = copy(user = f(user))

    @Test
    fun `changing only protein's goal sends that one leaf and nothing else`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Protein, "16")
        advanceTimeBy(300)
        vm.setGoal(Metric.Protein, "160") // typing within the debounce: one save
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals(1, api.calls("patch").size)
        assertEquals("""{"goals":{"protein":160}}""", body(api))
    }

    @Test
    fun `clearing the fiber goal sends null for that leaf`() = runTest {
        val api = FakeMeApi(fakeMe().withUser { it.copy(goals = it.goals.copy(fiber = 30)) })
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Fiber, "")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"fiber":null}}""", body(api))
    }

    @Test
    fun `auto-calc is unavailable with fat off, and turning fat off shows the server's auto-calc off`() = runTest {
        val start = fakeMe().withUser { it.copy(enabled = it.enabled.copy(carbs = true)) }
            .let { it.copy(features = it.features.copy(autoCalcCalories = true)) }
        val api = FakeMeApi(start)
        val vm = GoalsViewModel(api, start)
        assertTrue(vm.state.value.canAutoCalc)
        assertTrue(vm.state.value.form.autoCalc)

        api.patchResult = start.withUser { it.copy(enabled = it.enabled.copy(fat = false)) }
            .let { it.copy(features = it.features.copy(autoCalcCalories = false)) }
        vm.setEnabled(Metric.Fat, false)
        assertFalse("auto-calc needs fat on", vm.state.value.canAutoCalc)
        advanceTimeBy(1_001)
        runCurrent()
        // Only the toggle goes out; the server switches auto-calc off itself.
        assertEquals("""{"enabled":{"fat":false}}""", body(api))
        assertFalse("form shows the echo", vm.state.value.form.autoCalc)
        assertFalse(vm.state.value.base.autoCalc)
    }

    @Test
    fun `invalid goal or threshold text is not sent`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Protein, "abc")
        advanceTimeBy(1_001)
        assertTrue(api.calls("patch").isEmpty())
        // An invalid threshold no longer holds back the valid goal beside it.
        vm.setGoal(Metric.Protein, "151")
        vm.setThreshold("150")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"protein":151}}""", body(api))
        assertEquals("150", vm.state.value.form.threshold)
        assertTrue(vm.state.value.thresholdInvalid)
        vm.setThreshold("20")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goal_threshold":20}""", body(api, 1))
    }

    @Test
    fun `a goal above the server's 9999 is an error on its field, and a valid edit beside it still saves`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Calories, "99999")
        vm.setGoal(Metric.Protein, "160")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"protein":160}}""", body(api))
        assertTrue("99999 is past the server's limit", vm.state.value.invalid(Metric.Calories))
        assertEquals("the typed value stays visible, not the old goal", "99999", vm.state.value.form.row(Metric.Calories).goal)
        assertFalse(vm.state.value.invalid(Metric.Protein))
        vm.setGoal(Metric.Calories, "9999")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"calories":9999}}""", body(api, 1))
    }

    @Test
    fun `a 422 marks the rejected goal on its field and saves the other edits without it`() = runTest {
        val api = FakeMeApi()
        val reason = "must be between 1 and 500, or null to clear"
        api.failNext(ApiException(422, null, "One or more goal settings are invalid.", listOf(InvalidParam("goals.fat", reason))))
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Fat, "800")
        vm.setGoal(Metric.Protein, "160")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"protein":160,"fat":800}}""", body(api, 0))
        assertEquals("the valid edit is sent again without the rejected one", """{"goals":{"protein":160}}""", body(api, 1))
        assertEquals(reason, vm.state.value.serverError("goals.fat"))
        assertTrue(vm.state.value.invalid(Metric.Fat))
        assertEquals("no card-level message: the field says it", null, vm.state.value.error)
        assertEquals("800", vm.state.value.form.row(Metric.Fat).goal)
        // Editing the field clears its error and sends it again.
        vm.setGoal(Metric.Fat, "80")
        assertFalse(vm.state.value.invalid(Metric.Fat))
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"fat":80}}""", body(api, 2))
        assertEquals(3, api.calls("patch").size)
    }

    @Test
    fun `mode and toggle changes are sent as values, never null`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setMode(Metric.Protein, "target")
        vm.setEnabled(Metric.Sugar, true)
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goal_modes":{"protein":"target"},"enabled":{"sugar":true}}""", body(api))
    }

    @Test
    fun `the echo becomes the base, is published for the shell, and a second save diffs against it`() = runTest {
        val api = FakeMeApi()
        val echoes = mutableListOf<Me>()
        val vm = GoalsViewModel(api, api.me, onMeChanged = { echoes += it })
        val echo = api.me.withUser { it.copy(goals = it.goals.copy(protein = 160)) }
        api.patchResult = echo
        vm.setGoal(Metric.Protein, "160")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals(listOf(echo), echoes)
        vm.setGoal(Metric.Fat, "80")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"fat":80}}""", body(api, 1))
    }

    // Backlog (SSE/echo robustness): the echo went through a SharedFlow without replay that
    // only the Settings screen collected. Leaving Settings flushes the pending save, so its echo
    // landed with nobody listening and was dropped: Today kept the old goal until a resync.
    @Test
    fun `the echo of a save flushed on leaving Settings still reaches the shell`() = runTest {
        val api = FakeMeApi()
        val shell = mutableListOf<Me>()
        val vm = GoalsViewModel(api, api.me, onMeChanged = { shell += it })
        val echo = api.me.withUser { it.copy(goals = it.goals.copy(protein = 160)) }
        api.patchResult = echo
        vm.setGoal(Metric.Protein, "160")
        vm.flush() // the screen is gone: no one collects anything from the ViewModel now
        runCurrent()
        assertEquals(listOf(echo), shell)
    }

    @Test
    fun `a failed save keeps the typing and retries the same leaves next time`() = runTest {
        val api = FakeMeApi()
        api.failNext(ApiException(500, null, "boom"))
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Protein, "160")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("boom", vm.state.value.error)
        assertEquals("160", vm.state.value.form.row(Metric.Protein).goal)
        vm.setThreshold("20")
        advanceTimeBy(1_001)
        runCurrent()
        assertEquals("""{"goals":{"protein":160},"goal_threshold":20}""", body(api, 1))
    }

    @Test
    fun `body fat toggles at once through features`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setBodyFat(false)
        runCurrent()
        assertEquals("""{"features":{"body_fat":false}}""", body(api))
    }

    @Test
    fun `leaving with an unsaved edit saves it at once`() = runTest {
        val api = FakeMeApi()
        val vm = GoalsViewModel(api, api.me)
        vm.setGoal(Metric.Protein, "170")
        vm.flush()
        runCurrent()
        assertEquals("""{"goals":{"protein":170}}""", body(api))
    }

    // The app's copy of the server's default modes (service.MacroGoalModes). The Go test
    // TestClientGoalModeDefaultsMatchServer reads this file too; this pin is what runs on an
    // app-only change, which skips the Go suite.
    @Test
    fun `default modes are protein and fiber targets, the rest limits`() {
        assertEquals(MacroSet("limit", "target", "limit", "limit", "target", "limit"), MeUser.DEFAULT_MODES)
    }

    @Test
    fun `a mode the payload lacks shows as the metric's default and an untouched form sends nothing`() {
        val me = fakeMe().withUser { it.copy(goalModes = MacroSet("", "", "junk", "", "", "")) }
        val form = GoalsForm.from(me)
        assertEquals("limit", form.row(Metric.Calories).mode)
        assertEquals("target", form.row(Metric.Protein).mode)
        assertEquals("limit", form.row(Metric.Carbs).mode)
        assertEquals("target", form.row(Metric.Fiber).mode)
        assertEquals("limit", form.row(Metric.Sugar).mode)
        assertEquals(null, goalsPatch(form, form))
    }

    @Test
    fun `a goal_modes object missing from me decodes as the default modes`() {
        val me = fakeMe()
        val json = to.schauer.schautrack.data.ApiJson
        val raw = json.encodeToString(Me.serializer(), me)
        val stripped = json.parseToJsonElement(raw).let { el ->
            val obj = el as kotlinx.serialization.json.JsonObject
            val user = (obj["user"] as kotlinx.serialization.json.JsonObject).filterKeys { it != "goal_modes" }
            kotlinx.serialization.json.JsonObject(obj + ("user" to kotlinx.serialization.json.JsonObject(user)))
        }
        val decoded = json.decodeFromJsonElement(Me.serializer(), stripped)
        assertEquals("target", GoalsForm.from(decoded).row(Metric.Protein).mode)
    }
}
