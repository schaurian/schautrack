package to.schauer.schautrack.ui.settings

import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.encodeBody
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.ui.FakeStore
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.settings.sections.DarkBaseOption
import to.schauer.schautrack.ui.settings.sections.PreferencesViewModel
import to.schauer.schautrack.ui.settings.sections.filterTimezones
import to.schauer.schautrack.ui.settings.sections.pickDarkBase
import to.schauer.schautrack.ui.settings.sections.timezoneChoices
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.theme.ThemePref

@OptIn(ExperimentalCoroutinesApi::class)
class PreferencesTest {
    @get:Rule val main = MainDispatcherRule()

    private fun body(api: FakeMeApi, i: Int = 0): String = encodeBody(api.calls("patch")[i].args[0] as MePatch)

    @Test
    fun `picking Graphite stores #242424 as the dark base and a new controller reads it back`() {
        val store = FakeStore()
        val theme = ThemeController(store)
        pickDarkBase(theme, DarkBaseOption.Graphite)
        assertEquals(Color(0xFF242424), theme.darkBase)
        assertEquals("#242424", store.darkBase)
        assertEquals(DarkBaseOption.Graphite, DarkBaseOption.of(ThemeController(store).darkBase))
    }

    @Test
    fun `the default dark base is the Dark grey preset`() {
        assertEquals(DarkBaseOption.DarkGrey, DarkBaseOption.of(ThemeController(FakeStore()).darkBase))
        val theme = ThemeController(FakeStore())
        theme.updatePref(ThemePref.Dark)
        assertEquals(ThemePref.Dark, theme.pref)
    }

    @Test
    fun `a preference's echo reaches the shell with no screen collecting`() = runTest {
        val api = FakeMeApi()
        val echo = api.me.let { it.copy(user = it.user.copy(weightUnit = "lb")) }
        api.patchResult = echo
        val shell = mutableListOf<to.schauer.schautrack.data.model.Me>()
        val vm = PreferencesViewModel(api, api.me, onMeChanged = { shell += it })
        vm.setWeightUnit("lb")
        runCurrent()
        assertEquals(listOf(echo), shell)
    }

    @Test
    fun `each preference is sent on its own`() = runTest {
        val api = FakeMeApi()
        val vm = PreferencesViewModel(api, api.me)
        vm.setWeightUnit("lb")
        runCurrent()
        vm.setTimezone("America/New_York")
        runCurrent()
        vm.setLanguage("de")
        runCurrent()
        assertEquals("""{"weight_unit":"lb"}""", body(api, 0))
        assertEquals("""{"timezone":"America/New_York"}""", body(api, 1))
        assertEquals("""{"language":"de"}""", body(api, 2))
    }

    @Test
    fun `Automatic language clears the override with null`() = runTest {
        val api = FakeMeApi(FakeMeApi().me.let { it.copy(user = it.user.copy(language = "de")) })
        val vm = PreferencesViewModel(api, api.me)
        vm.setLanguage(null)
        runCurrent()
        assertEquals("""{"language":null}""", body(api))
    }

    @Test
    fun `the week start is sent as week_start, Automatic as null`() = runTest {
        val api = FakeMeApi()
        val vm = PreferencesViewModel(api, api.me)
        api.patchResult = api.me.let { it.copy(user = it.user.copy(weekStart = "saturday")) }
        vm.setWeekStart("saturday")
        runCurrent()
        assertEquals("""{"week_start":"saturday"}""", body(api, 0))
        assertEquals("saturday", vm.state.value.weekStart)
        api.patchResult = null
        vm.setWeekStart(null)
        runCurrent()
        assertEquals("""{"week_start":null}""", body(api, 1))
        assertEquals(null, vm.state.value.weekStart)
    }

    @Test
    fun `the app locale switches only after the server stored the language`() = runTest {
        val api = FakeMeApi()
        val vm = PreferencesViewModel(api, api.me)
        api.failNext(ApiException(422, "validation", "Unsupported language"))
        vm.setLanguage("de")
        runCurrent()
        assertEquals(emptyList<String?>(), vm.languageSaved.replayCache)
        vm.setLanguage("de")
        runCurrent()
        assertEquals(listOf<String?>("de"), vm.languageSaved.replayCache)
        vm.languageApplied()
        assertEquals(emptyList<String?>(), vm.languageSaved.replayCache)
    }

    @Test
    fun `a rejected timezone reverts the field and shows the server's reason`() = runTest {
        val api = FakeMeApi()
        api.failNext(ApiException(422, "validation", "Unknown timezone"))
        val vm = PreferencesViewModel(api, api.me)
        vm.setTimezone("Mars/Olympus")
        runCurrent()
        assertEquals("Europe/Berlin", vm.state.value.timezone)
        assertEquals("Unknown timezone", vm.state.value.error)
    }

    @Test
    fun `timezone choices are region zones plus UTC, searchable with spaces`() {
        val all = setOf("Europe/Berlin", "America/New_York", "US/Pacific", "Etc/GMT+3", "UTC", "SystemV/AST4")
        val choices = timezoneChoices(all)
        assertEquals(listOf("America/New_York", "Europe/Berlin", "UTC"), choices)
        assertEquals(listOf("America/New_York"), filterTimezones(choices, "new york"))
        assertTrue(timezoneChoices().contains("Europe/Berlin"))
        assertFalse(timezoneChoices().contains("US/Pacific"))
    }
}
