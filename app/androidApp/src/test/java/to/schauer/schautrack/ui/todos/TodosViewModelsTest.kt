package to.schauer.schautrack.ui.todos

import to.schauer.schautrack.resources.*
import to.schauer.schautrack.data.minusDays
import to.schauer.schautrack.data.plusDays
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.FeaturesPatch
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Schedule
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.TodoPatch
import to.schauer.schautrack.data.model.encodeBody
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.fakes.FakeTodosApi
import to.schauer.schautrack.fakes.fakeMe
import kotlinx.datetime.LocalDate

/** Task L3 tests 2–4: optimistic ticks, the schedule on the wire, the switches. */
@OptIn(ExperimentalCoroutinesApi::class)
class TodosViewModelsTest {
    private val day = LocalDate.parse("2026-12-06")

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun TestScope.main() = Dispatchers.setMain(StandardTestDispatcher(testScheduler))

    // ---- TodosCard ----

    @Test
    fun `a failed tick reverts the checkbox and shows a toast`() = runTest {
        main()
        val todos = FakeTodosApi().apply { dayResult = listOf(TodoDayItem(1, "Stretch", completed = false, streak = 2, missedSince = "2026-12-04")) }
        val vm = TodosCardViewModel(todos, day, userId = null, readOnly = false)
        advanceUntilIdle()

        todos.failNext(ApiException(500, null, "boom"))
        vm.toggle(1)
        val optimistic = vm.state.value.items.single()
        assertTrue("the row flips at once", optimistic.completed)
        assertEquals(3, optimistic.streak)
        assertNull(optimistic.missedSince)

        advanceUntilIdle()
        val after = vm.state.value
        assertEquals(TodoDayItem(1, "Stretch", completed = false, streak = 2, missedSince = "2026-12-04"), after.items.single())
        assertEquals(Res.string.dashboard__todos_toastupdatefailed, after.toast)
        assertTrue(after.pending.isEmpty())
        assertEquals(listOf(1L, day, true), todos.calls("setCompletion").single().args)
    }

    @Test
    fun `a tick states the result for the viewed day and then refetches`() = runTest {
        main()
        val todos = FakeTodosApi().apply { dayResult = listOf(TodoDayItem(1, "Stretch", completed = true, streak = 4)) }
        val vm = TodosCardViewModel(todos, day, userId = null, readOnly = false)
        advanceUntilIdle()
        vm.toggle(1)
        vm.toggle(1) // a second tap while the first write is in flight is ignored
        advanceUntilIdle()
        assertEquals(listOf(listOf(1L, day, false)), todos.calls("setCompletion").map { it.args })
        assertEquals("initial load + the refetch after the write", 2, todos.calls("day").size)
        assertNull(vm.state.value.toast)
    }

    @Test
    fun `a friend's todos are read-only, and unshared ones read Not shared`() = runTest {
        main()
        val todos = FakeTodosApi().apply { dayResult = listOf(TodoDayItem(1, "Stretch")) }
        val vm = TodosCardViewModel(todos, day, userId = 9, readOnly = true)
        advanceUntilIdle()
        vm.toggle(1)
        advanceUntilIdle()
        assertTrue(todos.calls("setCompletion").isEmpty())
        assertEquals(9L, todos.calls("day").single().args[1])

        todos.failNext(ApiException(403, null, "not shared"))
        val hidden = TodosCardViewModel(todos, day, userId = 9, readOnly = true)
        advanceUntilIdle()
        assertTrue(hidden.state.value.notShared)
    }

    @Test
    fun `row state and missed badge follow the web`() {
        val today = day
        val open = TodoDayItem(1, "x", timeOfDay = "18:00")
        assertEquals(TodoRowState.Upcoming, todoRowState(open, today, today, "09:00"))
        assertEquals(TodoRowState.Overdue, todoRowState(open, today, today, "18:00"))
        assertEquals(TodoRowState.Overdue, todoRowState(open, today.minusDays(1), today, "09:00"))
        assertEquals(TodoRowState.Completed, todoRowState(open.copy(completed = true), today, today, "23:00"))
        // Round-2 finding 6: no time of day, viewed today → overdue (web getTodoState); a later day → upcoming.
        val anytime = TodoDayItem(2, "y", timeOfDay = null)
        assertEquals(TodoRowState.Overdue, todoRowState(anytime, today, today, "00:01"))
        assertEquals(TodoRowState.Upcoming, todoRowState(anytime, today.plusDays(1), today, "00:01"))
        assertEquals(1L, missedDays("2026-12-05", today))
        assertEquals(3L, missedDays("2026-12-03", today))
        assertNull(missedDays("2026-12-06", today))
        assertNull(missedDays(null, today))
    }

    // ---- TodoManager ----

    @Test
    fun `a weekdays schedule Mon Wed Fri goes on the wire as the server reads it`() = runTest {
        main()
        val todos = FakeTodosApi()
        var changed = 0
        val vm = TodoManagerViewModel(todos, onChanged = { changed++ }, newKey = { "k-${todos.calls.size}" })
        advanceUntilIdle()

        vm.startAdd()
        vm.updateAdd { it.copy(name = "  Stretch  ") }
        vm.updateAdd { it.withWeekdays() } // starts from Mon–Fri, as the web
        assertEquals(WORKDAYS, vm.state.value.adding!!.days)
        vm.updateAdd { it.toggleDay(2) }
        vm.updateAdd { it.toggleDay(4) }
        vm.create()
        advanceUntilIdle()

        val body = todos.calls("create").single().args[0] as TodoInput
        assertEquals("""{"name":"Stretch","schedule":{"type":"weekdays","days":[1,3,5]}}""", encodeBody(body))
        assertNull("the form closes", vm.state.value.adding)
        assertEquals(1, changed)
    }

    @Test
    fun `the last weekday cannot be cleared and daily sends no days`() {
        val one = TodoForm(name = "x", daily = false, days = setOf(3))
        assertEquals(setOf(3), one.toggleDay(3).days)
        assertEquals(Schedule.Daily, one.withDaily().schedule())
        assertEquals("""{"type":"daily"}""", encodeBody(one.withDaily().schedule()))
        assertFalse(TodoForm(name = " ").valid)
    }

    @Test
    fun `editing sends name, schedule and a cleared time`() = runTest {
        main()
        val todos = FakeTodosApi().apply { this.todos += Todo(5, "Walk", Schedule.Daily, "07:30") }
        val vm = TodoManagerViewModel(todos)
        advanceUntilIdle()
        vm.startEdit(vm.state.value.todos.single())
        assertEquals("07:30", vm.state.value.editing.time)
        vm.updateEdit { it.copy(time = null) }
        vm.saveEdit()
        advanceUntilIdle()
        val patch = todos.calls("update").single().args[1] as TodoPatch
        assertEquals("""{"name":"Walk","schedule":{"type":"daily"},"time_of_day":null}""", encodeBody(patch))
        assertNull(vm.state.value.editingId)
    }

    @Test
    fun `a retried add reuses its idempotency key, the next todo gets a new one`() = runTest {
        main()
        val todos = FakeTodosApi()
        var n = 0
        val vm = TodoManagerViewModel(todos, newKey = { "key-${n++}" })
        advanceUntilIdle()
        vm.startAdd()
        vm.updateAdd { it.copy(name = "Read", time = "21:00") }
        todos.failNext(ApiException(503, null, "busy"))
        vm.create()
        advanceUntilIdle()
        assertEquals(Res.string.dashboard__todos_toastcreatefailed, vm.state.value.toast)
        vm.create()
        advanceUntilIdle()
        val keys = todos.calls("create").map { it.args[1] }
        assertEquals(keys[0], keys[1])
        assertEquals("""{"name":"Read","schedule":{"type":"daily"},"time_of_day":"21:00"}""", encodeBody(todos.calls("create")[1].args[0] as TodoInput))

        vm.startAdd()
        vm.updateAdd { it.copy(name = "Write") }
        vm.create()
        advanceUntilIdle()
        assertNotEquals(keys[0], todos.calls("create").last().args[1])
    }

    // ---- Settings switches (test 4) ----

    private fun Me.withNotes(on: Boolean) = copy(features = features.copy(notes = on))

    @Test
    fun `toggling notes off patches features and hides the note card`() = runTest {
        main()
        val start = fakeMe().withNotes(true)
        val meApi = FakeMeApi(start).apply { patchResult = start.withNotes(false) }
        val seen = mutableListOf<Me>()
        val vm = TodosNotesSettingsViewModel(meApi, start, onMeChanged = { seen += it })

        vm.set(DayFeature.Notes, false)
        assertFalse("the switch flips at once", vm.state.value.notes)
        runCurrent()
        advanceUntilIdle()

        val patch = meApi.calls("patch").single().args[0] as MePatch
        assertEquals(MePatch(features = Optional.Value(FeaturesPatch(notes = Optional.Value(false)))), patch)
        assertEquals("""{"features":{"notes":false}}""", encodeBody(patch))
        assertFalse(to.schauer.schautrack.ui.notes.noteCardVisible(seen.single(), null))
        assertTrue("todos are untouched", vm.state.value.todos)
    }

    @Test
    fun `a failed switch reverts with the web's toast`() = runTest {
        main()
        val start = fakeMe()
        val meApi = FakeMeApi(start).apply { failNext(ApiException(500, null, "boom")) }
        val seen = mutableListOf<Me>()
        val vm = TodosNotesSettingsViewModel(meApi, start, onMeChanged = { seen += it })
        vm.set(DayFeature.Todos, false)
        advanceUntilIdle()
        assertTrue(vm.state.value.todos)
        assertEquals(Res.string.settings__todo_togglefailed, vm.state.value.toast)
        assertTrue(seen.isEmpty())
        assertTrue(todosCardVisible(start, null))
    }
}
