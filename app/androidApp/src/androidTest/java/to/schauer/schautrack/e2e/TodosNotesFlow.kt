package to.schauer.schautrack.e2e

import to.schauer.schautrack.data.http.asTransport
import kotlinx.datetime.isoDayNumber
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.api.createApis
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.StToastHost
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.notes.NoteCard
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.todos.TodosCard
import kotlinx.datetime.LocalDate

/**
 * L3's flow (plan: "create a weekday todo, tick it on Today, write a note,
 * leave, come back, and the text is there").
 *
 * Settings runs through the real app. Today is still L1's stub at this base,
 * so the Today half hosts the real TodosCard and NoteCard in a plain activity,
 * against the same server and token; every write is checked on the server.
 */
@RunWith(AndroidJUnit4::class)
class TodosNotesFlow : E2eBase() {

    private lateinit var apis: Apis

    private fun waitUntil(what: String, timeoutMs: Long = 30_000, check: () -> Boolean) {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (runCatching(check).getOrDefault(false)) return
            Thread.sleep(250)
        }
        throw AssertionError("timed out waiting for: $what")
    }

    private fun click(tag: String) {
        waitForTag(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() } // not every host scrolls
        node.performClick()
        compose.waitForIdle()
    }

    private fun openSettingsTodos() {
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("settings-todos-notes")
        compose.onNodeWithTag("settings-todos-notes").performScrollTo()
        compose.waitForIdle()
    }

    @Test
    fun todosAndNotes() {
        launch()
        login()
        waitForTag("today-screen")
        val session = PrefsSessionStore(context).load() ?: error("no session after login")
        apis = createApis(session, OkHttpClient().asTransport())
        val me = runBlocking { apis.me.me() }
        val today = LocalDate.parse(me.server.today)
        val name = "L3 weekday ${System.currentTimeMillis() % 100_000}"

        // ---- Settings: switches on, a weekday todo at 07:30 that includes today ----
        openSettingsTodos()
        if (!me.features.todos) click("settings-todos-switch")
        if (!me.features.notes) click("settings-notes-switch")
        waitUntil("todos and notes on") { runBlocking { apis.me.me() }.features.let { it.todos && it.notes } }

        click("todo-add")
        compose.onNodeWithTag("todo-add-form-name").performScrollTo().performTextReplacement(name)
        click("todo-add-form-schedule-false")
        if (today.dayOfWeek.isoDayNumber !in 1..5) click("todo-add-form-day-${today.dayOfWeek.isoDayNumber}")
        click("todo-add-form-time-trigger")
        click("todo-add-form-time-h-07")
        click("todo-add-form-time-m-30")
        click("todo-add-form-time-done")
        click("todo-add-form-submit")
        waitUntil("the todo exists on the server") { runBlocking { apis.todos.list() }.any { it.name == name } }
        val todo = runBlocking { apis.todos.list() }.first { it.name == name }
        assertEquals("weekdays", todo.schedule.type)
        assertTrue(today.dayOfWeek.isoDayNumber in todo.schedule.days.orEmpty())
        assertEquals("07:30", todo.timeOfDay)
        waitForTag("todo-def-${todo.id}")
        compose.onNodeWithTag("todo-settings-card").performScrollTo()
        shot("settings-todos")

        setTheme(Mode.Dark)
        waitForTag("app-shell")
        openSettingsTodos()
        waitForTag("todo-def-${todo.id}")
        compose.onNodeWithTag("todo-settings-card").performScrollTo()
        shot("settings-todos")

        // ---- Today: the real cards, hosted ----
        val meNow = runBlocking { apis.me.me() } // features as just switched on
        val shown = mutableStateOf(true)
        val dark = mutableStateOf(true)
        val host = ActivityScenario.launch(ComponentActivity::class.java)
        host.onActivity { a ->
            a.setContent {
                val toasts = remember { StToastState() }
                SchautrackTheme(pref = if (dark.value) ThemePref.Dark else ThemePref.Light) {
                    CompositionLocalProvider(LocalStToastState provides toasts) {
                        Box(Modifier.fillMaxSize().background(LocalStColors.current.background)) {
                            Column(Modifier.safeDrawingPadding()) {
                                PageHeader("Today", statusBarInset = false)
                                if (shown.value) {
                                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                                        val events = remember { MutableSharedFlow<ServerEvent>() }
                                        TodosCard(apis, meNow, NavState(), today, userId = null, readOnly = false, events = events)
                                        NoteCard(apis, meNow, NavState(), today, userId = null, readOnly = false, events = events)
                                    }
                                }
                            }
                            StToastHost(toasts, Modifier.align(Alignment.BottomCenter).safeDrawingPadding())
                        }
                    }
                }
            }
        }
        waitForTag("todo-check-${todo.id}")
        click("todo-check-${todo.id}")
        waitUntil("the tick reached the server") {
            runBlocking { apis.todos.day(today) }.first { it.id == todo.id }.completed
        }

        val text = "Ate late; walked 5 km (L3 e2e)"
        click("note-edit")
        waitForTag("note-input")
        compose.onNodeWithTag("note-input").performTextReplacement(text)
        click("note-save")
        waitUntil("the note reached the server") { runBlocking { apis.notes.get(today) }.content == text }
        shown.value = false // leave and come back: the card shows what the server holds
        compose.waitForIdle()

        shown.value = true // come back
        waitForTag("note-text")
        compose.waitUntil(15_000) {
            compose.onAllNodes(hasTestTag("note-text") and hasText(text)).fetchSemanticsNodes().isNotEmpty()
        }
        waitForTag("todo-check-${todo.id}")
        shot("today-todos-notes")

        // Light: flip the host's theme only (setTheme would recreate the app over the host).
        dark.value = false
        compose.waitForIdle()
        Thread.sleep(500)
        device.executeShellCommand("screencap -p $SHOTS/light-today-todos-notes.png")
        host.close()

        // ---- clean up: the note, the todo, then sign out (revokes the token) ----
        runBlocking {
            apis.notes.put(today, "")
            apis.todos.delete(todo.id)
        }
        // Reopen the app (signed in from the stored session) to sign out through Account.
        scenario.close()
        launch()
        waitForTag("app-shell", 60_000)
        logout()
    }
}
