package to.schauer.schautrack.ui.notes

import to.schauer.schautrack.resources.*
import to.schauer.schautrack.data.minusDays
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.fakes.FakeNotesApi
import to.schauer.schautrack.fakes.fakeMe
import kotlinx.datetime.LocalDate

/** Task L3 test 1 (autosave and the flush on leave), plus the refetch and friend rules. */
@OptIn(ExperimentalCoroutinesApi::class)
class NoteViewModelTest {
    private val day = LocalDate.parse("2026-12-06")
    private val store = ViewModelStore()

    @After
    fun tearDown() {
        store.clear()
        Dispatchers.resetMain()
    }

    /** A ViewModel held in [store], as the activity holds the card's; `store.clear()` is the ViewModel going away. */
    private fun TestScope.note(notes: FakeNotesApi, userId: Long? = null, date: LocalDate = day): NoteViewModel {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val factory = viewModelFactory { initializer { NoteViewModel(notes, date, userId, readOnly = false, saveScope = this@note) } }
        return ViewModelProvider.create(store, factory)["note-$userId-$date", NoteViewModel::class]
    }

    private fun FakeNotesApi.puts() = calls("put").map { it.args[1] as String }

    @Test
    fun `typing a, ab, abc within the debounce saves once, abc`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()

        vm.onTextChange("a")
        advanceTimeBy(300)
        vm.onTextChange("ab")
        advanceTimeBy(300)
        vm.onTextChange("abc")
        advanceTimeBy(NOTE_DEBOUNCE_MS - 1)
        runCurrent()
        assertEquals("nothing is saved before 800 ms of quiet", emptyList<String>(), notes.puts())

        advanceUntilIdle()
        assertEquals(listOf("abc"), notes.puts())
        assertEquals(day, notes.calls("put").single().args[0])
        assertEquals(Res.string.settings__status_saved, vm.state.value.toast)
    }

    // Design review r1 #10: the note sheet saves on Save and closes only when the write landed.
    @Test
    fun `the sheet's Save writes the note now and reports whether it landed`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()

        var result: Boolean? = null
        notes.failNext(ApiException(500, null, "boom"))
        vm.saveNow("walked 5 km") { result = it }
        advanceUntilIdle()
        assertEquals(false, result)
        assertEquals("", vm.state.value.text)
        assertEquals(Res.string.dashboard__notes_toastsavefailed, vm.state.value.toast)

        vm.saveNow("walked 5 km") { result = it }
        advanceUntilIdle()
        assertEquals(true, result)
        assertEquals("walked 5 km", vm.state.value.text)
        assertEquals(listOf("walked 5 km", "walked 5 km"), notes.puts())
    }

    @Test
    fun `the character counter shows only near the limit`() {
        assertFalse(noteCounterVisible(0))
        assertFalse(noteCounterVisible(8_999))
        assertTrue(noteCounterVisible(9_000))
        assertTrue(noteCounterVisible(NOTE_MAX))
    }

    @Test
    fun `leaving with unsaved text saves it at once, and nothing fires after the ViewModel is gone`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()

        vm.onTextChange("half a thought")
        advanceTimeBy(100)
        vm.flush() // the card left the screen
        runCurrent()
        assertEquals("the leave saves without waiting for the debounce", listOf("half a thought"), notes.puts())

        store.clear() // the ViewModel is gone: its debounce must not fire a second write
        advanceUntilIdle()
        assertEquals(listOf("half a thought"), notes.puts())
        assertEquals("half a thought", notes.notes[day.toString()])
    }

    // Sweep APP-5: iOS needs the save's job to hold background time until the PUT has landed.
    @Test
    fun `the leave hands back the save's job, which ends when the note has landed`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()
        assertEquals(null, vm.flush())
        vm.onTextChange("before the swipe")
        val job = vm.flush()!!
        advanceUntilIdle()
        assertTrue(job.isCompleted)
        assertEquals(listOf("before the swipe"), notes.puts())
    }

    @Test
    fun `leaving with nothing typed writes nothing`() = runTest {
        val notes = FakeNotesApi().apply { this.notes[day.toString()] = "kept" }
        val vm = note(notes)
        advanceUntilIdle()
        vm.flush()
        advanceUntilIdle()
        assertEquals(emptyList<String>(), notes.puts())
        assertEquals("kept", vm.state.value.text)
    }

    @Test
    fun `a pending note is written to its own day, not the one shown next`() = runTest {
        val notes = FakeNotesApi()
        val yesterday = day.minusDays(1)
        val old = note(notes, date = yesterday)
        advanceUntilIdle()
        old.onTextChange("for yesterday")
        val next = note(notes, date = day) // the user stepped to the next day
        advanceUntilIdle() // which also lets the old debounce run
        old.flush()
        advanceUntilIdle()
        assertEquals(listOf(yesterday), notes.calls("put").map { it.args[0] })
        assertEquals("", next.state.value.text)
    }

    @Test
    fun `a refetch does not overwrite text that is not saved yet`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()
        vm.onTextChange("draft")
        notes.notes[day.toString()] = "from the web"
        vm.load()
        runCurrent()
        assertEquals("draft", vm.state.value.text)
    }

    @Test
    fun `a failed save keeps the text and shows the web's toast`() = runTest {
        val notes = FakeNotesApi()
        val vm = note(notes)
        advanceUntilIdle()
        notes.failNext(ApiException(500, null, "boom"))
        vm.onTextChange("x")
        advanceUntilIdle()
        assertEquals("x", vm.state.value.text)
        assertEquals(Res.string.dashboard__notes_toastsavefailed, vm.state.value.toast)
        assertFalse(vm.state.value.saving)
    }

    @Test
    fun `a friend's note is read-only, and an unshared one reads Not shared`() = runTest {
        val notes = FakeNotesApi()
        notes.failNext(ApiException(403, null, "not shared"))
        val vm = note(notes, userId = 9)
        advanceUntilIdle()
        assertTrue(vm.state.value.notShared)
        assertEquals(9L, notes.calls("get").single().args[1])
        vm.onTextChange("mine now")
        advanceUntilIdle()
        assertEquals(emptyList<String>(), notes.puts())
    }

    @Test
    fun `the note card shows for self only with notes on, and always for a friend`() {
        val on = fakeMe()
        val off = on.copy(features = on.features.copy(notes = false))
        assertTrue(noteCardVisible(on, null))
        assertFalse(noteCardVisible(off, null))
        assertTrue(noteCardVisible(off, 9))
    }
}
