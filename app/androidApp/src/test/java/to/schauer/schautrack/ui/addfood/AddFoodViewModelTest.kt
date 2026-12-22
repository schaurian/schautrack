package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.AiUsage
import to.schauer.schautrack.data.model.BarcodeFood
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Macros
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.MainDispatcherRule
import kotlinx.datetime.LocalDate
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest

class AddFoodViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val viewed = LocalDate.parse("2026-11-02") // the fixture's server today is 2026-12-06

    private fun me(
        autoCalc: Boolean = false,
        ai: AiUsage = AiUsage(usedToday = 3, dailyLimit = 10, remaining = 7),
        scopes: List<String> = listOf("entries:write", "foods:write", "ai:estimate"),
        barcode: Boolean = true,
    ): Me = fakeMe().let {
        it.copy(
            user = it.user.copy(ai = ai),
            token = it.token.copy(scopes = scopes),
            server = it.server.copy(features = it.server.features.copy(aiEstimate = true, barcode = barcode)),
            features = it.features.copy(autoCalcCalories = autoCalc),
        )
    }

    private var keys = 0
    private fun vm(f: FakeApis, me: Me = me()) = AddFoodViewModel(f.apis, me, viewed, decimalComma = false, newKey = { "key-${++keys}" })

    // ---- manual ----

    // Sweep finding: the typed Add food draft was lost when the process was killed with the sheet open.
    @Test
    fun `the draft round-trips through its saved text, and an empty form keeps nothing`() {
        val f = FakeApis()
        val first = vm(f)
        assertEquals(null, first.draft())
        first.onForm(ManualForm(name = "Soup", calories = "250", macros = mapOf(Metric.Protein to "12"), quantity = "2"))
        first.setDate(LocalDate.parse("2026-10-30"))
        val text = first.draft()!!

        val second = vm(f)
        second.restoreDraft(text)
        assertEquals(ManualForm(name = "Soup", calories = "250", macros = mapOf(Metric.Protein to "12"), quantity = "2"), second.state.value.form)
        assertEquals(LocalDate.parse("2026-10-30"), second.date.value)
        second.restoreDraft("not json")
        assertEquals("250", second.state.value.form.calories)
    }

    // Sweep APP-18: a date picked for one Track stuck for the session, so later meals silently went to the old day.
    @Test
    fun `after a Track the next entry goes to the viewed day again`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.onOpen()
        vm.setDate(LocalDate.parse("2026-11-01"))
        vm.onForm(ManualForm(calories = "100"))
        vm.track()
        assertEquals(Optional.Value("2026-11-01"), (f.entries.calls("create").single().args[0] as EntryCreate).date)
        assertEquals(viewed, vm.date.value)
    }

    @Test
    fun `a reopen forgets a picked date with nothing typed, and keeps it with a draft`() {
        val vm = vm(FakeApis())
        vm.onOpen()
        vm.setDate(LocalDate.parse("2026-11-01"))
        vm.onOpen() // closed and opened again, nothing typed
        assertEquals(viewed, vm.date.value)

        vm.setDate(LocalDate.parse("2026-11-01"))
        vm.onForm(ManualForm(name = "Soup"))
        vm.onOpen()
        assertEquals(LocalDate.parse("2026-11-01"), vm.date.value)
    }

    // Sweep APP-19: the ViewModel lives for the session, and read the account once.
    @Test
    fun `settings changed after the sheet was made show on the next open`() {
        val vm = vm(FakeApis())
        assertFalse(Metric.Fiber in vm.enabledMacros)
        val base = me()
        vm.setMe(base.copy(user = base.user.copy(enabled = base.user.enabled.copy(fiber = true)), features = base.features.copy(autoCalcCalories = true)))
        assertTrue(Metric.Fiber in vm.enabledMacros)
        assertTrue(vm.autoCalc)
    }

    // Sweep APP-20: a Track that landed after the sheet was swiped away closed the next sheet.
    @Test
    fun `a result for a sheet that was closed meanwhile never reaches the next one`() = runTest(UnconfinedTestDispatcher()) {
        val vm = vm(FakeApis())
        vm.onOpen()
        vm.onForm(ManualForm(calories = "100"))
        vm.track() // lands while no sheet listens
        vm.onOpen() // the next sheet
        val got = mutableListOf<AddFoodMessage>()
        val job = launch { vm.messages.toList(got) }
        assertEquals(emptyList<AddFoodMessage>(), got)

        vm.onForm(ManualForm(calories = "200"))
        vm.track() // this sheet's own Track still closes it
        assertTrue(got.single() is AddFoodMessage.Tracked)
        job.cancel()
    }

    // Review round 1 (row 22): a friend's chip opens the quantity picker too, and remembers whose food it is.
    @Test
    fun `the quantity picker keeps the owner of a shared food`() {
        val vm = vm(FakeApis())
        val food = SavedFood(id = 5, name = "Friend cake")
        vm.openQuantity(food, ownerId = 77)
        assertEquals(food, vm.state.value.quantityFor)
        assertEquals(77L, vm.state.value.quantityOwner)
        vm.openQuantity(null, ownerId = 77)
        assertEquals(null, vm.state.value.quantityOwner)
    }

    // Review round 1 (row 17): the form's date is the viewed day until the user picks another.
    @Test
    fun `a picked date is where the entry goes, never past the server's today`() {
        val f = FakeApis()
        val vm = vm(f)
        assertEquals(viewed, vm.date.value)
        vm.setDate(LocalDate.parse("2026-10-30"))
        vm.onForm(ManualForm(name = "Late", calories = "100"))
        vm.track()
        assertEquals(Optional.Value("2026-10-30"), (f.entries.calls("create").single().args[0] as EntryCreate).date)

        vm.setDate(LocalDate.parse("2027-01-01"))
        assertEquals(LocalDate.parse("2026-12-06"), vm.date.value)
    }

    // Round-2 finding 14: "Save as quick-add" is the web's button: it saves the form as a food now, without tracking.
    @Test
    fun `save as quick-add saves one portion as a food and tracks nothing`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.onForm(ManualForm(calories = "200"))
        assertFalse("no name yet: nothing to save", vm.canSaveAsFood())
        vm.saveAsFood()
        assertTrue(f.foods.calls("create").isEmpty())

        vm.onForm(ManualForm(name = " Granola ", calories = "2*100", macros = mapOf(Metric.Protein to "6"), quantity = "3"))
        assertTrue(vm.canSaveAsFood())
        vm.saveAsFood()
        val input = f.foods.calls("create").single().args[0] as SavedFoodInput
        assertEquals("Granola", input.name)
        assertEquals("one portion, not times Qty", Optional.Value(200), input.calories)
        assertEquals(Optional.Value(6), input.protein)
        assertTrue("saving a food tracks nothing", f.entries.calls("create").isEmpty())
        assertFalse(vm.state.value.savingFood)
    }

    @Test
    fun `manual Track sends the evaluated expression on the viewed day`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.onForm(ManualForm(name = " Porridge ", calories = "2*150+30", macros = mapOf(Metric.Protein to "12.5")))
        vm.track()
        val body = f.entries.calls("create").single().args[0] as EntryCreate
        assertEquals(Optional.Value(330), body.calories)
        assertEquals(Optional.Value("Porridge"), body.name)
        assertEquals(Optional.Value("2026-11-02"), body.date)
        assertEquals(Optional.Value(13), body.protein)
        assertEquals(Optional.Absent, body.carbs) // not enabled for this account
    }

    @Test
    fun `quantity scales before rounding`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.onForm(ManualForm(calories = "100", macros = mapOf(Metric.Protein to "12.5"), quantity = "2"))
        vm.track()
        val body = f.entries.calls("create").single().args[0] as EntryCreate
        assertEquals(Optional.Value(200), body.calories)
        assertEquals(Optional.Value(25), body.protein)
    }

    @Test
    fun `an invalid expression blocks Track and flags the field`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.onForm(ManualForm(calories = "2**3"))
        vm.track()
        assertTrue(f.entries.calls("create").isEmpty())
        assertEquals(FieldCheck.Invalid, vm.state.value.errors["calories"])
    }

    /** Plan L2 test 2 (M-L2-3): under auto-calc the create body has no calories key, even when a scan prefilled them. */
    @Test
    fun `under auto-calc calories are never sent`() {
        val f = FakeApis()
        f.foods.barcodeResult = BarcodeFood("Oats", 380.0, mapOf(Metric.Protein to 13.0), null, null, null)
        val vm = vm(f, me(autoCalc = true))
        vm.lookup("4006381333931")
        vm.useBarcodeResult()
        assertEquals("380", vm.state.value.form.calories)
        vm.track()
        val body = f.entries.calls("create").single().args[0] as EntryCreate
        assertEquals(Optional.Absent, body.calories)
        assertEquals(Optional.Value(13), body.protein)
    }

    @Test
    fun `a retried Track reuses its key and the next entry gets a new one`() {
        val f = FakeApis()
        val vm = vm(f)
        f.entries.failNext(java.io.IOException("timeout"))
        vm.onForm(ManualForm(calories = "100"))
        vm.track()
        vm.track()
        vm.onForm(ManualForm(calories = "50"))
        vm.track()
        val k = f.entries.calls("create").map { it.args[1] }
        assertEquals(k[0], k[1])
        assertNotEquals(k[1], k[2])
    }

    // ---- photo ----

    /** Plan L2 test 6 (M-L2-1): with nothing left today the estimate is not sent. */
    @Test
    fun `no estimate is sent when the daily allowance is spent`() {
        val f = FakeApis()
        val vm = vm(f, me(ai = AiUsage(usedToday = 10, dailyLimit = 10, remaining = 0)))
        assertTrue(vm.state.value.aiBlocked)
        vm.setPhoto("data:image/jpeg;base64,AAAA")
        vm.estimate()
        assertTrue(f.foods.calls("estimate").isEmpty())
    }

    @Test
    fun `an unlimited allowance estimates, fills the form and re-reads the usage`() {
        val f = FakeApis()
        f.me.me = me(ai = AiUsage(usedToday = 4, dailyLimit = null, remaining = null))
        val vm = vm(f, me(ai = AiUsage(usedToday = 3, dailyLimit = null, remaining = null)))
        vm.show(AddFoodView.Photo)
        vm.setPhoto("data:image/jpeg;base64,AAAA")
        vm.estimate()
        assertEquals(1, f.foods.calls("estimate").size)
        val s = vm.state.value
        assertEquals(AddFoodView.Manual, s.view)
        assertEquals("Soup", s.form.name)
        assertEquals("320", s.form.calories)
        assertEquals(4, s.ai.usedToday)
        assertEquals(1, f.me.calls("me").size)
    }

    // Design review r1, P1 #3: nothing is sent before the user agreed, once, to send photos to the named provider.
    @Test
    fun `no estimate is sent before consent, and consenting records it on the server`() {
        val f = FakeApis()
        val asked = AiUsage(usedToday = 0, dailyLimit = null, remaining = null, provider = "Google Gemini", photoConsent = false)
        f.me.patchResult = me(ai = asked.copy(photoConsent = true))
        val vm = vm(f, me(ai = asked))
        vm.show(AddFoodView.Photo)
        assertTrue(vm.state.value.photoConsentNeeded)
        vm.setPhoto("data:image/jpeg;base64,AAAA")
        vm.estimate()
        assertTrue(f.foods.calls("estimate").isEmpty())

        vm.consentToPhotos()
        assertEquals(MePatch(aiPhotoConsent = Optional.Value(true)), f.me.calls("patch").single().args[0])
        assertFalse(vm.state.value.photoConsentNeeded)
        assertEquals("Google Gemini", vm.state.value.ai.provider)
        vm.estimate()
        assertEquals(1, f.foods.calls("estimate").size)
    }

    @Test
    fun `a failed consent keeps asking and says so`() {
        val f = FakeApis()
        f.me.failNext(RuntimeException("offline"))
        val vm = vm(f, me(ai = AiUsage(dailyLimit = null, remaining = null, provider = "OpenAI", photoConsent = false)))
        vm.consentToPhotos()
        assertTrue(vm.state.value.consentFailed)
        assertTrue(vm.state.value.photoConsentNeeded)
    }

    // Design review r1 #12: Saved foods → Manage opens the manager in the sheet; Back returns to the list, re-read.
    @Test
    fun `back from the manager returns to the saved list and reloads it`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.show(AddFoodView.Saved)
        val loads = f.foods.calls("saved").size
        vm.show(AddFoodView.Manage)
        assertEquals(AddFoodView.Manage, vm.state.value.view)
        assertTrue(vm.back())
        assertEquals(AddFoodView.Saved, vm.state.value.view)
        assertTrue(f.foods.calls("saved").size > loads)
        assertTrue(vm.back())
        assertEquals(AddFoodView.Manual, vm.state.value.view)
    }

    @Test
    fun `no estimate without the ai scope`() {
        val f = FakeApis()
        val vm = vm(f, me(scopes = listOf("entries:write")))
        assertFalse(vm.aiAvailable)
        vm.setPhoto("data:image/jpeg;base64,AAAA")
        vm.estimate()
        assertTrue(f.foods.calls("estimate").isEmpty())
    }

    @Test
    fun `an account without a key (cap 0) gets no Photo method`() {
        val vm = vm(FakeApis(), me(ai = AiUsage(usedToday = 0, dailyLimit = 0, remaining = 0)))
        assertFalse(vm.aiAvailable)
    }

    // ---- barcode ----

    /** Plan L2 test 3, through the ViewModel: A, B, B → one lookup, for B. */
    @Test
    fun `frames A B B look up B once`() {
        val f = FakeApis()
        val vm = vm(f)
        for (c in listOf("A1234567", "B1234567", "B1234567", "B1234567")) vm.onFrameCode(c)
        assertEquals(listOf(listOf<Any?>("B1234567")), f.foods.calls("barcode").map { it.args })
    }

    @Test
    fun `a 404 is product not found`() {
        val f = FakeApis()
        val vm = vm(f)
        f.foods.failNext(ApiException(404, null, "not found"))
        vm.setManualCode("40063813")
        vm.lookupManual()
        assertEquals(BarcodePhase.Failed(BarcodeError.NotFound), vm.state.value.barcode)
    }

    @Test
    fun `a short manual code is refused without a lookup`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.setManualCode("1234")
        vm.lookupManual()
        assertEquals(BarcodePhase.Failed(BarcodeError.Invalid), vm.state.value.barcode)
        assertTrue(f.foods.calls("barcode").isEmpty())
    }

    @Test
    fun `a product scales to the chosen grams`() {
        val f = FakeApis()
        f.foods.barcodeResult = BarcodeFood("Nutella", 539.0, mapOf(Metric.Protein to 6.3, Metric.Carbs to 57.5), "15 g", 15.0, null)
        val vm = vm(f)
        vm.lookup("3017620422003")
        val p = vm.state.value.barcode as BarcodePhase.Found
        assertEquals("15", p.grams)
        assertEquals(81 to mapOf(Metric.Protein to 1), vm.scaled(p)) // carbs are not enabled
    }

    // ---- saved foods ----

    private fun link(id: Long, saved: Boolean) = Link(userId = id, email = "f$id@example.org", sharesWithMe = Shares(savedfoods = saved))

    /** Plan L2 test 4 (M-L2-2): only links that share savedfoods are asked. */
    @Test
    fun `saved foods are fetched for me and sharing friends only`() {
        val f = FakeApis()
        f.links.links = Links(data = listOf(link(7, saved = true), link(8, saved = false)))
        f.foods.savedByUser[null] = listOf(SavedFood(1, "Mine"))
        f.foods.savedByUser[7L] = listOf(SavedFood(2, "Anna's"))
        f.foods.savedByUser[8L] = listOf(SavedFood(3, "Bert's"))
        val vm = vm(f)
        assertEquals(setOf(null, 7L), f.foods.calls("saved").map { it.args[0] }.toSet())
        assertEquals(listOf(null, 7L), vm.state.value.saved.map { it.ownerId })
        // Named like everywhere else: the link label, else the email's local part (design review r1 #5).
        assertEquals("f7", vm.state.value.saved[1].ownerName)
    }

    /** Plan L2 test 5: tracking logs on the viewed day, not today. */
    @Test
    fun `tracking my saved food uses the viewed day`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.trackSaved(SavedFood(5, "Coffee", calories = 35), ownerId = null, quantity = 2)
        val call = f.foods.calls("track").single()
        assertEquals(5L, call.args[0])
        assertEquals(viewed, call.args[1])
        assertEquals(2, call.args[3])
    }

    @Test
    fun `a friend's food is logged as an entry with its values`() {
        val f = FakeApis()
        val vm = vm(f)
        vm.trackSaved(SavedFood(9, "Cake", calories = 300, emoji = "🍰", macros = Macros(protein = 4, carbs = 40)), ownerId = 7, quantity = 2)
        assertTrue(f.foods.calls("track").isEmpty())
        val body = f.entries.calls("create").single().args[0] as EntryCreate
        assertEquals(Optional.Value(600), body.calories)
        assertEquals(Optional.Value(8), body.protein)
        assertEquals(Optional.Absent, body.carbs) // carbs are not enabled
        assertEquals(Optional.Value("2026-11-02"), body.date)
        assertEquals(Optional.Value("🍰 Cake"), body.name)
    }

    @Test
    fun `Back returns to Manual first`() {
        val vm = vm(FakeApis())
        vm.show(AddFoodView.Scan)
        assertTrue(vm.back())
        assertEquals(AddFoodView.Manual, vm.state.value.view)
        assertFalse(vm.back())
    }
}
