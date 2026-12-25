package to.schauer.schautrack.ui.plan

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.PlanMetrics
import to.schauer.schautrack.data.model.PlanMetricsView
import to.schauer.schautrack.data.model.WeightGoal
import to.schauer.schautrack.data.model.encodeBody
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.fakes.FakePlanApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.MainDispatcherRule

@OptIn(ExperimentalCoroutinesApi::class)
class PlanViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val complete = PlanMetricsView(180.0, 1990, "male", "moderate", complete = true)
    private fun goal(target: Double, rate: Double) = WeightGoal(id = 1, startWeight = target + 15, targetWeight = target, paceMode = "rate", ratePerWeek = rate)

    @Test
    fun `a lb account's goal sheet prefills in lb and submits the same number, unconverted`() = runTest {
        val api = FakePlanApi(Plan(unit = "lb", metrics = complete, goal = goal(165.0, 1.0), currentWeight = 180.0))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openGoal()
        assertEquals("165", vm.state.value.goalDraft.target)
        assertEquals("1", vm.state.value.goalDraft.rate)
        vm.saveGoal()
        runCurrent()
        val sent = api.calls("putGoal").single().args[0] as PlanGoalInput
        assertEquals(165.0, sent.targetWeight, 0.0)
        assertEquals("""{"target_weight":165.0,"pace_mode":"rate","rate_per_week":1.0}""", encodeBody(sent))
        assertNull("sheet closes", vm.state.value.sheet)
    }

    @Test
    fun `a kg goal round-trips as typed`() = runTest {
        val api = FakePlanApi(Plan(unit = "kg", metrics = complete, goal = goal(75.0, 0.5), currentWeight = 80.0))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openGoal()
        vm.saveGoal()
        runCurrent()
        assertEquals("""{"target_weight":75.0,"pace_mode":"rate","rate_per_week":0.5}""", encodeBody(api.calls("putGoal").single().args[0] as PlanGoalInput))
    }

    @Test
    fun `a goal by date sends the date and no rate`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete, currentWeight = 80.0))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openGoal()
        vm.editGoal { it.copy(target = "72,5", paceMode = "date", rate = "0.5", date = "2027-03-01") }
        vm.saveGoal()
        runCurrent()
        assertEquals("""{"target_weight":72.5,"pace_mode":"date","target_date":"2027-03-01"}""", encodeBody(api.calls("putGoal").single().args[0] as PlanGoalInput))
    }

    @Test
    fun `an incomplete goal draft is not sent`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete, currentWeight = 80.0))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openGoal()
        vm.editGoal { it.copy(target = "75") }
        assertFalse(vm.state.value.goalSavable)
        vm.saveGoal()
        runCurrent()
        assertTrue(api.calls("putGoal").isEmpty())
    }

    @Test
    fun `409 no-current-weight shows the web's copy`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openGoal()
        vm.editGoal { it.copy(target = "75", rate = "0.5") }
        api.failNext(ApiException(409, "https://schautrack.com/problems/no-current-weight", "A goal starts from the latest weight reading."))
        vm.saveGoal()
        runCurrent()
        assertEquals("Log a weight entry before setting a goal.", vm.state.value.sheetError)
        assertEquals(PlanSheet.Goal, vm.state.value.sheet)
    }

    @Test
    fun `other errors show the server's detail`() {
        assertEquals("bad", PlanViewModel.goalError(ApiException(422, "validation", "bad")))
        assertEquals("x", PlanViewModel.goalError(ApiException(409, "no-budget", "x")))
    }

    @Test
    fun `apply budget refetches the plan and me, and publishes the new goal`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete, goal = goal(75.0, 0.5), currentWeight = 80.0, currentCalorieGoal = 2000))
        val meApi = FakeMeApi()
        val got = mutableListOf<Me>()
        // No collector: the shell gets the new goal even when Plan was left before me answered.
        val vm = PlanViewModel(api, meApi, newKey = { "key-1" }, onMeChanged = { got += it })
        val after = fakeMe().let { it.copy(user = it.user.copy(dailyGoal = 1800, goals = it.user.goals.copy(calories = 1800))) }
        meApi.me = after
        api.plan = api.plan.copy(currentCalorieGoal = 1800)
        vm.applyBudget()
        runCurrent()
        assertEquals(listOf("plan", "applyBudget", "plan"), api.calls.map { it.name })
        assertEquals("key-1", api.calls("applyBudget").single().args[0])
        assertEquals(1, meApi.calls("me").size)
        assertEquals(1800, got.single().user.goals.calories)
        assertEquals(1800, vm.state.value.plan?.currentCalorieGoal)
        assertFalse(vm.state.value.applying)
    }

    @Test
    fun `a failed apply says so and does not refetch me`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete))
        val meApi = FakeMeApi()
        val vm = PlanViewModel(api, meApi)
        val notices = mutableListOf<PlanNotice>()
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) { vm.notices.toList(notices) }
        api.failNext(ApiException(409, "no-budget", "No budget"))
        vm.applyBudget()
        runCurrent()
        assertEquals(listOf<PlanNotice>(PlanNotice.BudgetFailed("No budget")), notices)
        assertTrue(meApi.calls("me").isEmpty())
    }

    @Test
    fun `metrics are put as all four, blanks as explicit nulls`() = runTest {
        val api = FakePlanApi(Plan())
        val vm = PlanViewModel(api, FakeMeApi())
        vm.openMetrics()
        vm.editMetrics { it.copy(height = "180", sex = "female") }
        vm.saveMetrics()
        runCurrent()
        val sent = api.calls("putMetrics").single().args[0] as PlanMetrics
        assertEquals("""{"height_cm":180.0,"birth_year":null,"sex":"female","activity_level":null}""", encodeBody(sent))
    }

    @Test
    fun `clear metrics erases them and reloads`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.clearMetrics()
        runCurrent()
        assertEquals(listOf("plan", "clearMetrics", "plan"), api.calls.map { it.name })
    }

    @Test
    fun `abandon asks first, then abandons and reloads`() = runTest {
        val api = FakePlanApi(Plan(metrics = complete, goal = goal(75.0, 0.5)))
        val vm = PlanViewModel(api, FakeMeApi())
        vm.askAbandon()
        assertTrue(vm.state.value.confirmAbandon)
        assertTrue(api.calls("abandonGoal").isEmpty())
        vm.abandonGoal()
        runCurrent()
        assertEquals(listOf("plan", "abandonGoal", "plan"), api.calls.map { it.name })
        assertFalse(vm.state.value.confirmAbandon)
    }

    @Test
    fun `change events refetch once after the debounce`() = runTest {
        val api = FakePlanApi(Plan())
        val vm = PlanViewModel(api, FakeMeApi())
        vm.onChangeEvent()
        advanceTimeBy(100)
        vm.onChangeEvent()
        advanceTimeBy(301)
        runCurrent()
        assertEquals(2, api.calls("plan").size)
    }

    @Test
    fun `setup leads while metrics, weight or goal is missing`() = runTest {
        val vm = PlanViewModel(FakePlanApi(Plan(metrics = complete, currentWeight = 80.0)), FakeMeApi())
        runCurrent()
        assertTrue(vm.state.value.needsSetup)
        val done = PlanViewModel(FakePlanApi(Plan(metrics = complete, currentWeight = 80.0, goal = goal(75.0, 0.5))), FakeMeApi())
        runCurrent()
        assertFalse(done.state.value.needsSetup)
    }

    @Test
    fun `progress is the share of start-to-target covered, for loss and gain`() {
        assertEquals(50f, progressPct(Plan(goal = WeightGoal(1, startWeight = 90.0, targetWeight = 80.0, paceMode = "rate"), currentWeight = 85.0))!!, 0.01f)
        assertEquals(25f, progressPct(Plan(goal = WeightGoal(1, startWeight = 60.0, targetWeight = 68.0, paceMode = "rate"), currentWeight = 62.0))!!, 0.01f)
        assertEquals(0f, progressPct(Plan(goal = WeightGoal(1, startWeight = 90.0, targetWeight = 80.0, paceMode = "rate"), currentWeight = 95.0))!!, 0.01f)
        assertNull(progressPct(Plan(goal = WeightGoal(1, startWeight = 90.0, targetWeight = 80.0, paceMode = "rate"))))
    }
}
