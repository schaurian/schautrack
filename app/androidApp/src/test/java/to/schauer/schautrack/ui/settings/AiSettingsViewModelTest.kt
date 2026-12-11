package to.schauer.schautrack.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.http.SessionExpired
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SessionUser
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.fakes.FakeAccountApi
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.sharing.AiSettingsViewModel

class AiSettingsViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private fun account(provider: String? = "openai", limit: Int? = 20) = FakeAccountApi().apply {
        settings = settings.copy(
            user = SessionUser(
                id = 7, email = "ana@example.org", preferredAiProvider = provider, aiModel = "gpt-4o",
                hasAiKey = true, aiKeyLast4 = "abcd", aiDailyLimit = limit,
            ),
        )
    }

    private fun vm(a: FakeAccountApi, stepUps: MutableList<StepUpRequired> = mutableListOf(), expired: IntArray = IntArray(1)) =
        AiSettingsViewModel(a, { e, _ -> stepUps += e }, { expired[0]++ })

    private fun saves(a: FakeAccountApi) = a.calls("aiSettings").map { it.args.single() as AiSettingsInput }

    @Test
    fun `an empty key with the same provider sends no key field, and nothing at all on its own`() {
        val a = account()
        val vm = vm(a)
        assertEquals("openai", vm.state.value.provider)
        assertTrue(vm.state.value.hasKey)

        vm.commitKey() // blank key field
        assertTrue("a blank key is never sent", saves(a).isEmpty())

        vm.setModel("gpt-5")
        vm.commitModel()
        assertEquals(
            listOf(AiSettingsInput(provider = Optional.Value("openai"), model = Optional.Value("gpt-5"), dailyLimit = Optional.Value("20"))),
            saves(a),
        )
    }

    @Test
    fun `every save carries provider, model and the stored daily limit, which the server would otherwise null`() {
        val a = account(limit = 5)
        val vm = vm(a)
        vm.setProvider("claude")
        val body = saves(a).single()
        assertEquals(Optional.Value("claude"), body.provider)
        assertEquals(Optional.Value("gpt-4o"), body.model)
        assertEquals(Optional.Value("5"), body.dailyLimit)
        assertEquals(Optional.Absent, body.key)
        assertEquals(Optional.Absent, body.clearSettings)
    }

    @Test
    fun `a committed key is sent with the current values and the field empties`() {
        val a = account()
        val vm = vm(a)
        vm.setKey(" sk-new-1234 ")
        vm.commitKey()
        assertEquals(
            AiSettingsInput(provider = Optional.Value("openai"), key = Optional.Value("sk-new-1234"), model = Optional.Value("gpt-4o"), dailyLimit = Optional.Value("20")),
            saves(a).single(),
        )
        assertEquals("", vm.state.value.key)
    }

    @Test
    fun `the refresh after a save never overwrites what the user is typing`() {
        val a = account()
        val vm = vm(a)
        vm.setModel("typed-but-not-committed")
        a.settings = a.settings.copy(user = a.settings.user.copy(aiModel = "something-else", hasAiKey = false, aiKeyLast4 = ""))
        vm.setProvider("claude")
        assertEquals("typed-but-not-committed", vm.state.value.model)
        assertEquals("claude", vm.state.value.provider)
        assertEquals("the key hint follows the server (a provider switch drops the key)", false, vm.state.value.hasKey)
    }

    @Test
    fun `an unchanged model is not saved again`() {
        val a = account()
        val vm = vm(a)
        vm.commitModel()
        assertTrue(saves(a).isEmpty())
    }

    @Test
    fun `clear sends clear_settings only`() {
        val a = account()
        val vm = vm(a)
        vm.clearAll()
        assertEquals(listOf(AiSettingsInput(clearSettings = Optional.Value("true"))), saves(a))
        assertEquals("", vm.state.value.provider)
        assertEquals(false, vm.state.value.hasKey)
    }

    @Test
    fun `step-up and an expired session go to the shell`() {
        val a = account()
        val stepUps = mutableListOf<StepUpRequired>()
        val expired = IntArray(1)
        val vm = vm(a, stepUps, expired)
        a.failNext(StepUpRequired(setOf(StepUpMethod.Password), totpRequired = false))
        vm.setProvider("gemini")
        assertEquals(1, stepUps.size)
        a.failNext(SessionExpired())
        vm.clearAll()
        assertEquals(1, expired[0])
    }

    @Test
    fun `the global-key notice shows only without an own key`() {
        val a = FakeAccountApi().apply { settings = settings.copy(user = SessionUser(id = 7, email = "x@example.org", hasAiKey = false, hasGlobalAiKey = true)) }
        assertTrue(vm(a).state.value.showGlobalKeyNotice)
        val b = account().apply { settings = settings.copy(user = settings.user.copy(hasGlobalAiKey = true)) }
        assertEquals(false, vm(b).state.value.showGlobalKeyNotice)
    }

    // Review r1 #24: the card shows that a provider/model change was saved.
    @Test
    fun `a provider save shows the saved state`() {
        val vm = vm(account())
        assertFalse(vm.state.value.saved)
        vm.setProvider("claude")
        assertTrue(vm.state.value.saved)
    }

    @Test
    fun `withdrawing photo consent patches it off and hides the row`() {
        val base = fakeMe()
        val consented = base.copy(user = base.user.copy(ai = base.user.ai.copy(provider = "OpenAI", photoConsent = true)))
        val meApi = FakeMeApi(consented).apply {
            patchResult = consented.copy(user = consented.user.copy(ai = consented.user.ai.copy(photoConsent = false)))
        }
        val vm = AiSettingsViewModel(account(), { _, _ -> }, {}, meApi = meApi, initialAi = consented.user.ai)
        assertEquals("OpenAI", vm.state.value.photoConsentProvider)

        vm.withdrawPhotoConsent()

        assertEquals(Optional.Value(false), (meApi.calls("patch").single().args.single() as MePatch).aiPhotoConsent)
        assertNull(vm.state.value.photoConsentProvider)
    }

    @Test
    fun `no consent on file means no withdraw row`() {
        val base = fakeMe()
        val notYet = base.user.ai.copy(provider = "OpenAI", photoConsent = false)
        val vm = AiSettingsViewModel(account(), { _, _ -> }, {}, meApi = FakeMeApi(base), initialAi = notYet)
        assertNull(vm.state.value.photoConsentProvider)
    }
}
