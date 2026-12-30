package to.schauer.schautrack.ui.settings

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.TodaySectionSetting
import to.schauer.schautrack.data.model.encodeBody
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.resources.*
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.settings.sections.TodaySectionsNotice
import to.schauer.schautrack.ui.settings.sections.TodaySectionsViewModel
import to.schauer.schautrack.ui.today.DEFAULT_TODAY_SECTIONS
import to.schauer.schautrack.ui.today.TodaySection
import to.schauer.schautrack.ui.today.resolveTodaySections
import to.schauer.schautrack.ui.today.todayOrder

/** A /me that answers a PATCH the way the server does: today_sections stored and normalized, todos/notes in features. */
private class EchoMeApi(var me: Me) : MeApi {
    val patches = mutableListOf<MePatch>()
    var fail: Throwable? = null
    override suspend fun me(): Me = me
    override suspend fun patch(p: MePatch): Me {
        patches += p
        fail?.let { fail = null; throw it }
        val ts = p.todaySections
        if (ts is Optional.Value) {
            val list = ts.v
            val rows = if (list == null) {
                DEFAULT_TODAY_SECTIONS.map { TodaySectionSetting(it.id, true) }
            } else resolveTodaySections(list).map { (s, v) -> TodaySectionSetting(s.id, v) }
            val todos = list?.firstOrNull { it.id == "todos" }?.visible ?: me.features.todos
            val notes = list?.firstOrNull { it.id == "notes" }?.visible ?: me.features.notes
            me = me.copy(
                user = me.user.copy(todaySections = rows.map {
                    when (it.id) { "todos" -> it.copy(visible = todos); "notes" -> it.copy(visible = notes); else -> it }
                }),
                features = me.features.copy(todos = todos, notes = notes),
            )
        }
        return me
    }
}

private fun meWith(vararg rows: Pair<String, Boolean>): Me = fakeMe().let { m ->
    m.copy(user = m.user.copy(todaySections = rows.map { (id, v) -> TodaySectionSetting(id, v) }))
}

private val DEFAULT_ROWS = arrayOf(
    "nutrition" to true, "entries" to true, "todos" to true, "weight" to true, "notes" to true, "timeline" to true,
)

@OptIn(ExperimentalCoroutinesApi::class)
class TodaySectionsViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private fun ids(vm: TodaySectionsViewModel) = vm.state.value.rows.map { it.section.id }

    @Test
    fun `move down saves the whole new order and hands the echo to the shell`() = runTest {
        val api = EchoMeApi(meWith(*DEFAULT_ROWS))
        val echoes = mutableListOf<Me>()
        val vm = TodaySectionsViewModel(api, api.me, { echoes += it })
        vm.move(0, 1)
        assertEquals(listOf("entries", "nutrition", "todos", "weight", "notes", "timeline"), ids(vm))
        assertEquals(1, api.patches.size)
        assertEquals(
            """{"today_sections":[{"id":"entries","visible":true},{"id":"nutrition","visible":true},{"id":"todos","visible":true},""" +
                """{"id":"weight","visible":true},{"id":"notes","visible":true},{"id":"timeline","visible":true}]}""",
            encodeBody(api.patches[0]),
        )
        assertEquals(listOf("entries", "nutrition", "todos", "weight", "notes", "timeline"), echoes.last().user.todaySections!!.map { it.id })
        assertEquals(TodaySectionsNotice.Moved(TodaySection.Nutrition, 2, 6), vm.state.value.notice)
    }

    @Test
    fun `moves past either end do nothing`() = runTest {
        val api = EchoMeApi(meWith(*DEFAULT_ROWS))
        val vm = TodaySectionsViewModel(api, api.me, {})
        vm.move(0, -1)
        vm.move(5, 1)
        assertEquals(DEFAULT_TODAY_SECTIONS.map { it.id }, ids(vm))
        assertTrue(api.patches.isEmpty())
    }

    @Test
    fun `hiding todos switches the todos feature off, and entries cannot be hidden`() = runTest {
        val api = EchoMeApi(meWith(*DEFAULT_ROWS))
        var last: Me? = null
        val vm = TodaySectionsViewModel(api, api.me, { last = it })
        vm.setVisible(TodaySection.Entries, false)
        assertTrue(api.patches.isEmpty())
        vm.setVisible(TodaySection.Todos, false)
        assertFalse(last!!.features.todos)
        assertFalse(vm.state.value.rows.first { it.section == TodaySection.Todos }.visible)
    }

    @Test
    fun `reset sends null, shows the default order and keeps the todos switch`() = runTest {
        val api = EchoMeApi(meWith("timeline" to false, "todos" to false, "entries" to true, "nutrition" to true, "weight" to true, "notes" to true))
        api.me = api.me.copy(features = api.me.features.copy(todos = false))
        val vm = TodaySectionsViewModel(api, api.me, {})
        assertFalse(vm.state.value.isDefault)
        vm.reset()
        assertEquals("""{"today_sections":null}""", encodeBody(api.patches.single()))
        assertEquals(DEFAULT_TODAY_SECTIONS.map { it.id }, ids(vm))
        assertFalse(vm.state.value.rows.first { it.section == TodaySection.Todos }.visible)
        assertTrue(vm.state.value.isDefault)
        assertEquals(TodaySectionsNotice.Reset, vm.state.value.notice)
    }

    @Test
    fun `a failed save puts the saved order back with a toast`() = runTest {
        val api = EchoMeApi(meWith(*DEFAULT_ROWS))
        api.fail = ApiException(500, null, "boom")
        val vm = TodaySectionsViewModel(api, api.me, {})
        vm.move(3, -1)
        assertEquals(DEFAULT_TODAY_SECTIONS.map { it.id }, ids(vm))
        assertEquals(Res.string.settings__todaysections_savefailed, vm.state.value.toast)
        vm.consumeToast()
        assertNull(vm.state.value.toast)
    }

    @Test
    fun `an older server without the setting hides the card`() = runTest {
        val me = fakeMe().let { it.copy(user = it.user.copy(todaySections = null)) }
        val vm = TodaySectionsViewModel(EchoMeApi(me), me, {})
        assertFalse(vm.state.value.available)
        vm.sync(meWith(*DEFAULT_ROWS))
        assertTrue(vm.state.value.available)
    }

    @Test
    fun `a newer me from elsewhere replaces the list`() = runTest {
        val api = EchoMeApi(meWith(*DEFAULT_ROWS))
        val vm = TodaySectionsViewModel(api, api.me, {})
        vm.sync(meWith("timeline" to true, "nutrition" to true, "entries" to true, "todos" to false, "weight" to true, "notes" to true))
        assertEquals("timeline", ids(vm).first())
    }
}

/** TodayLogic: the order Today renders, and the default table pinned (the Go parity test does not run on app-only changes). */
class TodayOrderTest {
    @Test
    fun `the default order is the server's`() {
        assertEquals(listOf("nutrition", "entries", "todos", "weight", "notes", "timeline"), DEFAULT_TODAY_SECTIONS.map { it.id })
    }

    @Test
    fun `no setting is the default order`() {
        assertEquals(DEFAULT_TODAY_SECTIONS, todayOrder(null, ownDay = true))
    }

    @Test
    fun `unknown and repeated ids are dropped, a missing one appended, entries never hidden`() {
        val list = listOf(
            TodaySectionSetting("water", true), TodaySectionSetting("timeline", false), TodaySectionSetting("entries", false),
            TodaySectionSetting("timeline", true), TodaySectionSetting("nutrition", true), TodaySectionSetting("todos", true),
            TodaySectionSetting("notes", true),
        )
        assertEquals(
            listOf(TodaySection.Entries, TodaySection.Nutrition, TodaySection.Todos, TodaySection.Notes, TodaySection.Weight),
            todayOrder(list, ownDay = true),
        )
    }

    @Test
    fun `a friend's day keeps your order and hidden weight, but their todos and notes stay`() {
        val list = listOf(
            TodaySectionSetting("notes", false), TodaySectionSetting("weight", false), TodaySectionSetting("entries", true),
            TodaySectionSetting("todos", false), TodaySectionSetting("timeline", true), TodaySectionSetting("nutrition", false),
        )
        assertEquals(listOf(TodaySection.Entries, TodaySection.Timeline), todayOrder(list, ownDay = true))
        assertEquals(
            listOf(TodaySection.Notes, TodaySection.Entries, TodaySection.Todos, TodaySection.Timeline),
            todayOrder(list, ownDay = false),
        )
    }
}
