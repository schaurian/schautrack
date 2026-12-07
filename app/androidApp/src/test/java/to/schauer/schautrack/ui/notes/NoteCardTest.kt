package to.schauer.schautrack.ui.notes

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.todos.TodosCard
import kotlinx.datetime.LocalDate

/** Task L3 test 4 on the composed tree: with notes (todos) off the card is not there and fetches nothing. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NoteCardTest {
    private val day = LocalDate.parse("2026-12-06")

    /** Composes both cards for self under [me]; returns the fakes and the height each card took. */
    private fun compose(me: Me): Triple<FakeApis, Int, Int> {
        val f = FakeApis()
        var noteHeight = -1
        var todosHeight = -1
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                Column {
                    Column(Modifier.onSizeChanged { noteHeight = it.height }) {
                        NoteCard(f.apis, me, NavState(), day, userId = null, readOnly = false, events = MutableSharedFlow<ServerEvent>())
                    }
                    Column(Modifier.onSizeChanged { todosHeight = it.height }) {
                        TodosCard(f.apis, me, NavState(), day, userId = null, readOnly = false, events = MutableSharedFlow<ServerEvent>())
                    }
                }
            }
        }
        repeat(3) { shadowOf(Looper.getMainLooper()).idle() }
        return Triple(f, noteHeight, todosHeight)
    }

    /** The note card alone in a linked account's (read-only) view; returns its height. */
    private fun friendNoteHeight(note: String): Int {
        val f = FakeApis()
        if (note.isNotEmpty()) f.notes.notes[day.toString()] = note
        var height = -1
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                Column(Modifier.onSizeChanged { height = it.height }) {
                    NoteCard(f.apis, fakeMe(), NavState(), day, userId = 99, readOnly = true, events = MutableSharedFlow<ServerEvent>())
                }
            }
        }
        repeat(3) { shadowOf(Looper.getMainLooper()).idle() }
        return height
    }

    // Round-2 finding 4: the web shows no Notes card for a linked account's empty note.
    @Test
    fun `a linked account's empty note shows no card, a written one does`() {
        assertEquals("no card for an empty shared note", 0, friendNoteHeight(""))
        assertTrue("the friend's note is shown", friendNoteHeight("Ate late") > 0)
    }

    @Test
    fun `with notes and todos off neither card is composed or fetches`() {
        val on = fakeMe()
        val (f, note, todos) = compose(on.copy(features = on.features.copy(notes = false, todos = false)))
        assertEquals(0, note)
        assertEquals(0, todos)
        assertTrue(f.notes.calls("get").isEmpty())
        assertTrue(f.todos.calls("day").isEmpty())
    }

    @Test
    fun `with notes and todos on both cards show and load the day`() {
        val (f, note, todos) = compose(fakeMe())
        assertTrue(note > 0)
        assertTrue(todos > 0)
        assertEquals(day, f.notes.calls("get").first().args[0])
        assertEquals(day, f.todos.calls("day").first().args[0])
    }
}
