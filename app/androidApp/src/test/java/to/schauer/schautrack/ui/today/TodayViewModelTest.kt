package to.schauer.schautrack.ui.today

import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.model.Days
import to.schauer.schautrack.data.model.DayGoal
import to.schauer.schautrack.data.model.DayStat
import to.schauer.schautrack.data.model.DotReason
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.EntryPatch
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Macros
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Shares
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.design.Status
import java.time.Clock
import java.time.Instant
import kotlinx.datetime.LocalDate
import java.time.ZoneOffset

/** Task L1 tests 1, 2, 4, 5 and 6 (ViewModel, fakes). Test 3 is TodayScreenFriendTest. */
@OptIn(ExperimentalCoroutinesApi::class)
class TodayViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val fake = FakeApis()
    private var keySeq = 0
    private val keys = mutableListOf<String>()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    /** The parity /me with a 2000 kcal LIMIT and a 10 % threshold (the fixture's own is target/15). */
    private fun me(today: String = "2026-12-06"): Me {
        val m = fakeMe()
        return m.copy(
            user = m.user.copy(
                goals = m.user.goals.copy(calories = 2000),
                goalModes = m.user.goalModes.copy(calories = "limit"),
                goalThreshold = 10,
                onboardingCompleted = true,
            ),
            server = m.server.copy(today = today),
        )
    }

    private fun vm(me: Me = me(), clock: kotlin.time.Clock = fixedClock("${me.server.today}T10:00:00Z")) =
        TodayViewModel(fake.apis, me, clock, newKey = { "key-${++keySeq}".also { keys += it } }, rollover = false)

    private fun settle() = dispatcher.scheduler.advanceUntilIdle()

    private fun entry(id: Long, date: String, kcal: Int, name: String? = "Toast", protein: Int? = 10) =
        Entry(id = id, date = date, calories = kcal, name = name, macros = Macros(protein = protein))

    // 1 — B2 test 6's day: 2100 kcal against a 2000 limit with threshold 10 is over (warning);
    //     2300 is over_threshold (danger).
    @Test
    fun `ring status is warning when over and danger beyond the threshold`() {
        fake.entries.entries += entry(1, "2026-11-02", 1500)
        fake.entries.entries += entry(2, "2026-11-02", 600)
        val vm = vm(me(today = "2026-11-03"))
        settle()
        vm.selectDay(LocalDate.parse("2026-11-02"))
        settle()
        assertEquals(2100, vm.state.value.totalCalories)
        assertEquals(Status.Warning, vm.state.value.calorieStatus)

        fake.entries.entries += entry(3, "2026-11-02", 200)
        vm.refreshDay()
        settle()
        assertEquals(2300, vm.state.value.totalCalories)
        assertEquals(Status.Danger, vm.state.value.calorieStatus)

        // Under the goal is success, and the plain function agrees with the web's computeMacroStatus.
        assertEquals(Status.Success, macroStatus(1900, 2000, "limit", 10))
        assertEquals(Status.Warning, macroStatus(2100, 2000, "limit", 10))
        assertEquals(Status.Danger, macroStatus(2300, 2000, "limit", 10))
        assertEquals(Status.None, macroStatus(2300, null, "limit", 10))
        assertEquals(Status.Warning, macroStatus(140, 150, "target", 15))
        // Design review r1 #7: a missed target is amber however far it was missed; red is for limits.
        assertEquals(Status.Warning, macroStatus(100, 150, "target", 15))
    }

    // Design review r1 #7: today is not judged until its outcome is settled.
    @Test
    fun `today is neutral until its outcome is settled`() {
        assertEquals(Status.None, macroStatus(1900, 2000, "limit", 10, dayOver = false))
        assertEquals(Status.None, macroStatus(30, 140, "target", 10, dayOver = false))
        assertEquals(Status.Success, macroStatus(140, 140, "target", 10, dayOver = false))
        assertEquals(Status.Danger, macroStatus(2300, 2000, "limit", 10, dayOver = false))

        fake.entries.entries += entry(1, "2026-11-03", 1500, protein = 20)
        fake.entries.entries += entry(2, "2026-11-02", 1500, protein = 20)
        val vm = vm(me(today = "2026-11-03"))
        settle()
        assertEquals("today, under the limit: no verdict yet", Status.None, vm.state.value.calorieStatus)
        vm.selectDay(LocalDate.parse("2026-11-02"))
        settle()
        assertEquals("yesterday, under the limit: on goal", Status.Success, vm.state.value.calorieStatus)
    }

    // Round-2 finding 2 — the day lists entries as the web does: newest logged time first, not insertion order.
    @Test
    fun `entries are listed by logged time, newest first, like the web`() {
        val day = "2026-12-06"
        fake.entries.entries += Entry(id = 147, date = day, calories = 600, name = "Pasta", createdAt = "2026-12-06T20:52:00Z")
        fake.entries.entries += Entry(id = 148, date = day, calories = 300, name = "Seeded oats", createdAt = "2026-12-06T20:52:00Z")
        // Added last, but backdated to 08:00 Berlin: the web lists it at the bottom.
        fake.entries.entries += Entry(id = 165, date = day, calories = 250, name = "Early breakfast", createdAt = "2026-12-06T08:00:00.123456+01:00")
        val vm = vm()
        settle()
        assertEquals(listOf(148L, 147L, 165L), vm.state.value.entries.map { it.id })

        // An edit keeps the order the web would show.
        fake.entries.entries.replaceAll { if (it.id == 165L) it.copy(createdAt = "2026-12-06T21:30:00Z") else it }
        vm.refreshDay()
        settle()
        assertEquals(listOf(165L, 148L, 147L), vm.state.value.entries.map { it.id })
    }

    // 2 — Undo re-creates the entry with the same fields and a key of its own each time.
    @Test
    fun `delete then undo re-creates the same entry with a fresh key each time`() {
        val e = entry(1, "2026-12-06", 300, name = "Toast", protein = 10)
        fake.entries.entries += e
        val vm = vm()
        settle()

        vm.deleteEntry(e)
        settle()
        assertEquals(listOf(1L), fake.entries.calls("delete").map { it.args[0] })
        vm.undoDelete()
        settle()
        val first = fake.entries.calls("create").single()
        assertEquals(
            EntryCreate(
                calories = Optional.Value(300), name = Optional.Value("Toast"), date = Optional.Value("2026-12-06"),
                protein = Optional.Value(10), restore = Optional.Value(true),
            ),
            first.args[0],
        )

        // The restored entry (created with the first key) is deleted and undone again.
        val restored = vm.state.value.entries.single()
        vm.deleteEntry(restored)
        settle()
        vm.undoDelete()
        settle()
        val creates = fake.entries.calls("create")
        assertEquals(2, creates.size)
        assertEquals(restoreBody(restored), creates[1].args[0])
        assertNotEquals("each Undo needs its own Idempotency-Key", creates[0].args[1], creates[1].args[1])
    }

    // 3 lives in TodayScreenFriendTest (Robolectric, composed tree).

    // API-40: an older server refuses the unknown `restore` field; Undo still brings the entry back.
    @Test
    fun `undo against a server without the restore field retries without it`() {
        val e = entry(1, "2026-12-06", 500, name = "Shake", protein = 10)
        fake.entries.entries += e
        fake.entries.createFailure = { body ->
            if (body.restore is Optional.Value) ApiException(400, null, "Unknown field \"restore\".") else null
        }
        val vm = vm()
        settle()

        vm.deleteEntry(e)
        settle()
        vm.undoDelete()
        settle()

        val creates = fake.entries.calls("create")
        assertEquals(2, creates.size)
        assertEquals(Optional.Value(true), (creates[0].args[0] as EntryCreate).restore)
        assertEquals(restoreBody(e).copy(restore = Optional.Absent), creates[1].args[0])
        assertEquals("the 400 released the key, so the retry reuses it", creates[0].args[1], creates[1].args[1])
        assertEquals(null, vm.state.value.pendingUndo)
        assertEquals(listOf("Shake"), vm.state.value.entries.map { it.name })
    }

    // Any other refusal is not retried: Undo reports it failed.
    @Test
    fun `undo does not retry a refusal that is not about the restore field`() {
        val e = entry(1, "2026-12-06", 500, name = "Shake", protein = 10)
        fake.entries.entries += e
        fake.entries.createFailure = { ApiException(422, null, "The calorie value is out of range.") }
        val vm = vm()
        settle()

        vm.deleteEntry(e)
        settle()
        vm.undoDelete()
        settle()

        assertEquals(1, fake.entries.calls("create").size)
    }

    // Sweep APP-9: only the newest 120 readings were fetched, so an older day showed "No weigh-in".
    @Test
    fun `a day older than the newest 120 readings still shows its weigh-in and the one before`() {
        var d = java.time.LocalDate.parse("2026-12-06")
        repeat(200) { i -> fake.weight.weights += Weight(d.toString(), 70.0 + i / 10.0); d = d.minusDays(1) }
        val vm = vm()
        settle()
        val old = LocalDate.parse("2026-06-01") // reading #188
        vm.selectDay(old)
        settle()
        assertEquals("2026-06-01", vm.state.value.weight?.date)
        assertEquals("2026-05-31", vm.state.value.lastWeight?.date)
    }

    // Sweep APP-10: the sheet shows one decimal, and re-sent 80.25 as 80.2 when only body fat was added.
    @Test
    fun `an untouched weight keeps its stored decimals when body fat is added`() {
        fake.weight.weights += Weight("2026-12-06", 80.25)
        val vm = vm()
        settle()
        vm.saveWeight(formatDecimal(80.25), "20")
        settle()
        assertEquals(80.25, fake.weight.calls("put").last().args[1])

        vm.saveWeight("80.3", "20")
        settle()
        assertEquals(80.3, fake.weight.calls("put").last().args[1])
    }

    // 4 — body fat: leave sends no key, clear sends null, a new number sets it.
    @Test
    fun `body fat is absent when left, null when cleared, a value when set`() {
        fake.weight.weights += Weight("2026-12-06", 80.0, bodyFat = 20.0)
        val vm = vm()
        settle()
        assertEquals(20.0, vm.state.value.weight?.bodyFat)

        vm.saveWeight("80", "20")
        settle()
        assertEquals(Optional.Absent, fake.weight.calls("put").last().args[2])

        vm.saveWeight("80,5", "21.5")
        settle()
        assertEquals(80.5, fake.weight.calls("put").last().args[1])
        assertEquals(Optional.Value(21.5), fake.weight.calls("put").last().args[2])

        vm.saveWeight("80.5", "")
        settle()
        assertEquals(Optional.Value(null), fake.weight.calls("put").last().args[2])
        assertEquals(3, fake.weight.calls("put").size)

        // Out of range is refused before any request.
        vm.saveWeight("80.5", "90")
        settle()
        assertEquals(3, fake.weight.calls("put").size)
    }

    // Sweep APP-22: the plan card refetched only when the goal or unit changed, never on a new weight.
    @Test
    fun `the plan card refetches on a resync, an own change and a saved weight, not a friend's`() {
        val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 16)
        val vm = vm()
        settle()
        vm.watch(events)
        dispatcher.scheduler.runCurrent()
        var v = vm.state.value.planVersion

        events.tryEmit(ServerEvent("entry-change", 99))
        settle()
        assertEquals(v, vm.state.value.planVersion)

        events.tryEmit(ServerEvent("entry-change", 7))
        settle()
        assertTrue(vm.state.value.planVersion > v)
        v = vm.state.value.planVersion

        events.tryEmit(ServerEvent.Resync)
        settle()
        assertTrue(vm.state.value.planVersion > v)
        v = vm.state.value.planVersion

        vm.saveWeight("80", "")
        settle()
        assertTrue(vm.state.value.planVersion > v)
    }

    // Sweep APP-26: one failed refresh replaced a loaded empty day (rings, goals) with the error page.
    @Test
    fun `a failed refresh keeps a day already shown, even an empty one`() {
        val vm = vm()
        settle()
        assertTrue(vm.state.value.entries.isEmpty())
        fake.entries.failNext(java.io.IOException("offline"))
        vm.refreshDay()
        settle()
        assertEquals("offline", vm.state.value.error)
        assertFalse(vm.state.value.showsDayError)

        vm.selectDay(LocalDate.parse("2026-12-05")) // a new day that never loaded is the error page
        fake.entries.failNext(java.io.IOException("offline"))
        settle()
        assertTrue(vm.state.value.showsDayError)
    }

    // Sweep APP-15: a device clock ahead of the server got yesterday back at midnight and waited a day.
    @Test
    fun `at midnight the day is refetched until the server has moved on`() {
        val vm = vm()
        settle()
        val job = kotlinx.coroutines.CoroutineScope(dispatcher).launch { vm.rollOver() }
        dispatcher.scheduler.runCurrent()
        assertEquals(LocalDate.parse("2026-12-06"), vm.state.value.today)
        fake.me.me = me(today = "2026-12-07")
        dispatcher.scheduler.advanceTimeBy(TodayViewModel.ROLLOVER_RETRY_MS + 1)
        dispatcher.scheduler.runCurrent()
        assertEquals(LocalDate.parse("2026-12-07"), vm.state.value.today)
        assertTrue(job.isCompleted)
    }

    // Sweep APP-12: a linked person's running day counted as settled in their week summary.
    @Test
    fun `a linked person's today is the date in their timezone`() {
        fake.links.links = Links(listOf(Link(userId = 99, email = "la@example.org", timezone = "America/Los_Angeles")))
        val vm = vm(clock = fixedClock("2026-12-06T07:00:00Z")) // 23:00 on Dec 5 in Los Angeles
        settle()
        assertEquals(LocalDate.parse("2026-12-06"), vm.todayOf(null))
        assertEquals(LocalDate.parse("2026-12-05"), vm.todayOf(99))
    }

    // Sweep APP-25: past midnight yesterday's entries showed under the new day until it loaded.
    @Test
    fun `a midnight rollover starts the new day empty instead of showing yesterday's entries`() {
        fake.entries.entries += Entry(id = 1, date = "2026-12-06", calories = 300)
        val vm = vm()
        settle()
        assertEquals(1, vm.state.value.entries.size)
        vm.setMe(me(today = "2026-12-07"))
        assertEquals(LocalDate.parse("2026-12-07"), vm.state.value.selected)
        assertTrue(vm.state.value.entries.isEmpty())
    }

    // Sweep APP-25: a linked account's reading showed in the viewer's unit.
    @Test
    fun `the weight row shows the reading's own unit`() {
        val s = TodayState(me = me(), today = LocalDate.parse("2026-12-06"), selected = LocalDate.parse("2026-12-06"))
        assertEquals(s.me.user.weightUnit, s.shownWeightUnit)
        assertEquals("lb", s.copy(weight = Weight("2026-12-06", 176.0, unit = "lb")).shownWeightUnit)
        assertEquals("lb", s.copy(lastWeight = Weight("2026-12-01", 176.0, unit = "lb")).shownWeightUnit)
    }

    // 5 — live updates: another user's event does nothing while viewing self; your own refetches once after the debounce.
    @Test
    fun `events refetch only for the viewed user, once per debounce`() {
        val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 16)
        val vm = vm()
        settle()
        vm.watch(events)
        dispatcher.scheduler.runCurrent()
        val before = fake.entries.calls("list").size

        events.tryEmit(ServerEvent("entry-change", 99))
        dispatcher.scheduler.advanceTimeBy(1_000)
        dispatcher.scheduler.runCurrent()
        assertEquals("a friend's change must not refetch your day", before, fake.entries.calls("list").size)

        events.tryEmit(ServerEvent("entry-change", 7))
        dispatcher.scheduler.advanceTimeBy(100)
        events.tryEmit(ServerEvent("entry-change", 7))
        dispatcher.scheduler.advanceTimeBy(200)
        dispatcher.scheduler.runCurrent()
        assertEquals("nothing before the debounce ends", before, fake.entries.calls("list").size)
        dispatcher.scheduler.advanceTimeBy(TodayViewModel.DEBOUNCE_MS + 1)
        dispatcher.scheduler.runCurrent()
        assertEquals(before + 1, fake.entries.calls("list").size)
    }

    // Stale-data bug (0.8.1 on a phone): macros edited on the web while the app was in the
    // background never showed, because the stream is closed there and nothing refetched on return.
    @Test
    fun `a resync reloads the day, so macros edited elsewhere show without an event`() {
        val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 16)
        fake.entries.entries += entry(1, "2026-12-06", 300, name = "cat", protein = null)
        val vm = vm()
        settle()
        vm.watch(events)
        dispatcher.scheduler.runCurrent()
        assertEquals(0, vm.state.value.macroTotal(Metric.Protein))

        // Edited on the web while backgrounded: no entry-change reached the app.
        fake.entries.entries[0] = entry(1, "2026-12-06", 300, name = "cat", protein = 100)
        events.tryEmit(ServerEvent.Resync)
        settle()
        assertEquals("a resync must refetch the day", 100, vm.state.value.macroTotal(Metric.Protein))
        assertEquals(100, vm.state.value.entries.single().macros.protein)
    }

    @Test
    fun `pull to refresh reloads me, so macros enabled elsewhere show, and the day`() {
        val start = me().let { it.copy(user = it.user.copy(enabled = to.schauer.schautrack.data.model.MeUser.DEFAULT_ENABLED)) }
        fake.me.me = start
        fake.entries.entries += entry(1, "2026-12-06", 300, name = "cat", protein = null)
        val vm = vm(start)
        var pushed: Me? = null
        vm.onMeChanged = { pushed = it }
        settle()
        assertFalse(Metric.Carbs in vm.state.value.enabledMacros)

        val enabled = start.user.enabled.copy(protein = true, carbs = true, fat = true)
        fake.me.me = start.copy(user = start.user.copy(enabled = enabled))
        fake.entries.entries[0] = entry(1, "2026-12-06", 300, name = "cat", protein = 100)
        vm.refresh()
        assertTrue("the spinner shows while it runs", vm.state.value.refreshing)
        settle()
        val st = vm.state.value
        assertFalse(st.refreshing)
        assertEquals(listOf(Metric.Protein, Metric.Carbs, Metric.Fat), st.enabledMacros)
        assertEquals("the shell gets the fresh me (Settings, Plan follow it)", enabled, pushed?.user?.enabled)
        assertEquals(100, st.macroTotal(Metric.Protein))
    }

    @Test
    fun `showing Today again refetches a loaded day, and not before the first load`() {
        val vm = vm()
        vm.refreshIfLoaded()
        settle()
        assertEquals("init's own load only", 1, fake.entries.calls("list").size)
        fake.entries.entries += entry(1, "2026-12-06", 450)
        vm.refreshIfLoaded()
        settle()
        assertEquals(450, vm.state.value.totalCalories)
    }

    @Test
    fun `viewing a friend refetches on the friend's events, not on yours`() {
        fake.links.links = Links(listOf(Link(userId = 99, email = "kim@example.org", sharesWithMe = Shares(nutrition = true))))
        val events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 16)
        val vm = vm()
        settle()
        vm.selectUser(99)
        settle()
        vm.watch(events)
        dispatcher.scheduler.runCurrent()
        val before = fake.entries.calls("list").size
        events.tryEmit(ServerEvent("entry-change", 7))
        dispatcher.scheduler.advanceTimeBy(1_000)
        dispatcher.scheduler.runCurrent()
        assertEquals(before, fake.entries.calls("list").size)
        events.tryEmit(ServerEvent("entry-change", 99))
        dispatcher.scheduler.advanceTimeBy(1_000)
        dispatcher.scheduler.runCurrent()
        assertEquals(before + 1, fake.entries.calls("list").size)
        assertEquals(99L, fake.entries.calls("list").last().args[1])
    }

    // 6 — the day comes from the server: a device clock a day ahead does not move it.
    @Test
    fun `today is the server's even when the device clock is a day ahead`() {
        val vm = vm(me(today = "2026-12-06"), clock = fixedClock("2026-12-07T12:00:00Z"))
        settle()
        assertEquals(LocalDate.parse("2026-12-06"), vm.state.value.today)
        assertEquals(LocalDate.parse("2026-12-06"), vm.state.value.selected)
        assertEquals(LocalDate.parse("2026-12-06"), fake.entries.calls("list").last().args[0])
        vm.nextDay()
        settle()
        assertEquals("cannot step past the server's today", LocalDate.parse("2026-12-06"), vm.state.value.selected)
        assertEquals("the timeline ends on the server's today", LocalDate.parse("2026-12-06"), fake.days.calls("days").first().args[1])
    }

    // A linked account's calorie goal is judged in its own mode (its /days goals carry it), not as a
    // limit: 1200 of a 1500 target on a finished day is a missed target, not "on goal".
    @Test
    fun `a friend's calorie target is judged as a target`() {
        fake.links.links = Links(listOf(Link(userId = 99, email = "kim@example.org", sharesWithMe = Shares(nutrition = true))))
        fake.days.result = Days(
            listOf(DayStat("2026-12-05", 1200, status = "under", goals = listOf(DayGoal("calories", 1200, 1500, "target", "under")))),
            goal = 1500, threshold = 10,
        )
        fake.entries.entries += entry(5, "2026-12-05", 1200)
        val vm = vm()
        settle()
        vm.selectUser(99)
        vm.selectDay(LocalDate.parse("2026-12-05"))
        settle()
        assertEquals(Status.Warning, vm.state.value.calorieStatus)
    }

    @Test
    fun `friend view cannot write and only asks for what is shared`() {
        fake.links.links = Links(
            listOf(Link(userId = 99, email = "kim@example.org", sharesWithMe = Shares(nutrition = true, weight = false))),
        )
        fake.days.result = Days(listOf(DayStat("2026-12-06", 1600, status = "over", reason = DotReason("calories", 1600, 1500, "limit"))), goal = 1500, threshold = 10)
        val e = entry(5, "2026-12-06", 1600)
        fake.entries.entries += e
        val vm = vm()
        settle()
        vm.selectUser(99)
        settle()
        val s = vm.state.value
        assertFalse(s.canEdit)
        assertFalse(s.showsWeight)
        assertEquals("the friend's goal from /days", 1500, s.calorieGoal)
        assertEquals(Status.Warning, s.calorieStatus)
        assertTrue(fake.weight.calls("list").none { it.args[0] == 99L })
        // Timeline asks only for people who share nutrition.
        assertEquals(setOf(null, 99L), fake.days.calls("days").map { it.args[2] }.toSet())

        vm.deleteEntry(e)
        vm.saveWeight("80", "")
        settle()
        assertTrue(fake.entries.calls("delete").isEmpty())
        assertTrue(fake.weight.calls("put").isEmpty())
    }

    @Test
    fun `finishing the tour records onboarding as done once`() {
        val m = me().let { it.copy(user = it.user.copy(onboardingCompleted = false)) }
        fake.me.me = m
        val vm = vm(m)
        settle()
        vm.finishTour()
        settle()
        assertTrue(vm.state.value.tourDismissed)
        val p = fake.me.calls("patch").single().args[0] as to.schauer.schautrack.data.model.MePatch
        assertEquals(Optional.Value(true), p.onboardingCompleted)
        assertEquals(to.schauer.schautrack.data.model.MePatch(onboardingCompleted = Optional.Value(true)), p)
    }

    // The Timeline is a week strip: this week up to today, ‹ a week back (a year at most), never a future week.
    @Test
    fun `the timeline asks for one week, steps back, never forward past this week, and follows the picked day`() {
        // 2026-12-06 is a Sunday: with Monday first, this week is Nov 30 – Dec 6.
        val vm = vm(me(today = "2026-12-06"))
        settle()
        val first = fake.days.calls("days").last()
        assertEquals(LocalDate.parse("2026-11-30"), first.args[0])
        assertEquals(LocalDate.parse("2026-12-06"), first.args[1])
        assertEquals(LocalDate.parse("2026-11-30"), vm.state.value.timelineWeek)

        vm.showWeek(-1)
        settle()
        assertEquals(LocalDate.parse("2026-11-23") to LocalDate.parse("2026-11-29"), fake.days.calls("days").last().let { it.args[0] to it.args[1] })
        assertEquals(LocalDate.parse("2026-11-23"), vm.state.value.timelineWeek)

        val calls = fake.days.calls("days").size
        vm.showWeek(0)
        vm.showWeek(1)
        settle()
        assertEquals("no future week", 0, vm.state.value.weekOffset)
        vm.showWeek(-60)
        settle()
        assertEquals("a year back at most", -MAX_WEEKS_BACK, vm.state.value.weekOffset)
        assertTrue(fake.days.calls("days").size > calls)

        // Picking a day moves the strip to its week.
        vm.selectDay(LocalDate.parse("2026-11-18"))
        settle()
        assertEquals(-2, vm.state.value.weekOffset)
        assertEquals(LocalDate.parse("2026-11-16"), fake.days.calls("days").last().args[0])
    }

    // Review round 1 (M5): the edit sheet's save sends each changed field under its own key.
    @Test
    fun `updateEntry patches only what changed, each macro under its own key`() {
        val e = Entry(id = 7, date = "2026-12-06", calories = 600, name = "Lunch", macros = Macros(protein = 10, carbs = 20, fat = 5, fiber = 3))
        fake.entries.entries += e
        val vm = vm()
        settle()

        vm.updateEntry(e, "Lunch", -300, mapOf(Metric.Protein to 10, Metric.Carbs to 40, Metric.Fat to null, Metric.Fiber to 3))
        settle()
        val (id, patch) = fake.entries.calls("update").single().args
        assertEquals(7L, id)
        assertEquals(
            EntryPatch(calories = Optional.Value(-300), carbs = Optional.Value(40), fat = Optional.Value(null)),
            patch,
        )

        // Nothing changed: no request at all.
        vm.updateEntry(e, " Lunch ", null, mapOf(Metric.Protein to 10, Metric.Carbs to 20))
        settle()
        assertEquals(1, fake.entries.calls("update").size)
    }

    // Review round 1: a day that fails to load never shows the previous day's rows under its date.
    @Test
    fun `a failed load of another day shows none of the previous day's entries`() {
        fake.entries.entries += entry(1, "2026-12-06", 1380)
        val vm = vm()
        settle()
        assertEquals(1380, vm.state.value.totalCalories)

        fake.entries.failNext(java.io.IOException("Failed to connect"))
        vm.previousDay()
        settle()
        val st = vm.state.value
        assertEquals(LocalDate.parse("2026-12-05"), st.selected)
        assertEquals(emptyList<Entry>(), st.entries)
        assertEquals(0, st.totalCalories)
        assertEquals("Failed to connect", st.error)

        // Retry loads the day and clears the error.
        vm.retryDay()
        settle()
        assertEquals(null, vm.state.value.error)
    }

    // Review round 1: a delete the server never saw puts the row back, even when the reload fails too.
    @Test
    fun `a failed delete puts the row back in its place`() {
        val a = entry(1, "2026-12-06", 100, name = "A")
        val b = entry(2, "2026-12-06", 200, name = "B")
        val c = entry(3, "2026-12-06", 300, name = "C")
        fake.entries.entries += listOf(a, b, c)
        val vm = vm()
        settle()
        val shown = vm.state.value.entries.map { it.id }

        fake.entries.failNext(java.io.IOException("offline")) // delete
        fake.entries.failNext(java.io.IOException("offline")) // the reload after it
        vm.deleteEntry(b)
        settle()
        assertEquals("the row is back where it was", shown, vm.state.value.entries.map { it.id })
        assertEquals(TodayNotice.DeleteFailed, vm.state.value.notice)
    }

    // Sweep finding: after process death Today reopened on today, not the day being viewed.
    @Test
    fun `a restored day is shown again, and a day past today falls back to today`() {
        val back = TodayViewModel(fake.apis, me(), fixedClock("2026-12-06T10:00:00Z"), rollover = false, initialDay = LocalDate.parse("2026-11-29"))
        settle()
        assertEquals(LocalDate.parse("2026-11-29"), back.state.value.selected)
        assertEquals("the timeline follows it to its week", -1, back.state.value.weekOffset)
        assertTrue(fake.entries.calls("list").any { it.args[0] == LocalDate.parse("2026-11-29") })

        val future = TodayViewModel(fake.apis, me(), fixedClock("2026-12-06T10:00:00Z"), rollover = false, initialDay = LocalDate.parse("2026-12-09"))
        assertEquals(LocalDate.parse("2026-12-06"), future.state.value.selected)
    }
}

private fun fixedClock(iso: String): kotlin.time.Clock = object : kotlin.time.Clock {
    override fun now(): kotlin.time.Instant = kotlin.time.Instant.parse(iso)
}
