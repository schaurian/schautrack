package to.schauer.schautrack.fakes

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.Fixtures
import to.schauer.schautrack.data.api.DaysApi
import to.schauer.schautrack.data.api.EntriesApi
import to.schauer.schautrack.data.api.EventsApi
import to.schauer.schautrack.data.api.FoodsApi
import to.schauer.schautrack.data.api.LinksApi
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.api.NotesApi
import to.schauer.schautrack.data.api.PlanApi
import to.schauer.schautrack.data.api.TodosApi
import to.schauer.schautrack.data.api.WeightApi
import to.schauer.schautrack.data.model.AppliedBudget
import to.schauer.schautrack.data.model.BarcodeFood
import to.schauer.schautrack.data.model.Days
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.EntryPatch
import to.schauer.schautrack.data.model.Estimate
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Note
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.PlanMetrics
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SavedFoodPatch
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.TodoPatch
import to.schauer.schautrack.data.model.Weight
import kotlinx.datetime.LocalDate

/** The parity /me fixture as an object. */
fun fakeMe(): Me = ApiJson.decodeFromString(Fixtures.meV2())

class FakeMeApi(var me: Me = fakeMe()) : FakeBase(), MeApi {
    /** What [patch] returns; defaults to the current [me]. */
    var patchResult: Me? = null
    override suspend fun me(): Me { record("me"); return me }
    override suspend fun patch(p: MePatch): Me { record("patch", p); return patchResult ?: me }
}

class FakeDaysApi(var result: Days = Days()) : FakeBase(), DaysApi {
    override suspend fun days(from: LocalDate, to: LocalDate, user: Long?): Days {
        record("days", from, to, user); return result
    }
}

class FakeEntriesApi : FakeBase(), EntriesApi {
    /** Entries by day; [list] filters by date. */
    val entries = mutableListOf<Entry>()
    var savedFood: SavedFood = SavedFood(id = 900, name = "Saved")
    private var nextId = 1000L

    /** When set, [create] records the call and then throws what this returns for the body, if anything. */
    var createFailure: ((EntryCreate) -> Exception?)? = null

    override suspend fun list(date: LocalDate, user: Long?): List<Entry> {
        record("list", date, user); return entries.filter { it.date == date.toString() }
    }

    override suspend fun create(body: EntryCreate, idempotencyKey: String): Entry {
        record("create", body, idempotencyKey)
        createFailure?.invoke(body)?.let { throw it }
        val e = Entry(
            id = nextId++,
            date = body.date.orElse(null) ?: "",
            calories = body.calories.orElse(null) ?: 0,
            name = body.name.orElse(null),
        )
        entries += e
        return e
    }

    override suspend fun update(id: Long, patch: EntryPatch): Entry {
        record("update", id, patch); return entries.first { it.id == id }
    }

    override suspend fun delete(id: Long) { record("delete", id); entries.removeAll { it.id == id } }

    override suspend fun saveAsFood(id: Long, idempotencyKey: String): SavedFood {
        record("saveAsFood", id, idempotencyKey); return savedFood
    }
}

class FakeWeightApi : FakeBase(), WeightApi {
    val weights = mutableListOf<Weight>()

    override suspend fun list(user: Long?, limit: Int, to: LocalDate?): List<Weight> {
        if (to == null) record("list", user, limit) else record("list", user, limit, to)
        return weights.filter { to == null || it.date <= to.toString() }.sortedByDescending { it.date }.take(limit)
    }

    override suspend fun put(date: LocalDate, weight: Double, bodyFat: Optional<Double>): Weight {
        record("put", date, weight, bodyFat)
        val old = weights.firstOrNull { it.date == date.toString() }
        weights.removeAll { it.date == date.toString() }
        return Weight(date.toString(), weight, bodyFat = bodyFat.orElse(old?.bodyFat)).also { weights += it }
    }

    override suspend fun delete(date: LocalDate) { record("delete", date); weights.removeAll { it.date == date.toString() } }
}

class FakeFoodsApi : FakeBase(), FoodsApi {
    /** Saved foods by owner: null = own. */
    val savedByUser = mutableMapOf<Long?, List<SavedFood>>()
    var trackResult: Entry = Entry(id = 1, date = "", calories = 0)
    var barcodeResult = BarcodeFood("Product", 100.0, emptyMap(), null, null, null)
    var estimateResult = Estimate("Soup", 320, "high", emptyMap())
    private var nextId = 2000L

    override suspend fun saved(user: Long?): List<SavedFood> { record("saved", user); return savedByUser[user].orEmpty() }

    override suspend fun create(body: SavedFoodInput, idempotencyKey: String): SavedFood {
        record("create", body, idempotencyKey)
        return SavedFood(id = nextId++, name = body.name, calories = body.calories.orElse(null))
    }

    override suspend fun update(id: Long, patch: SavedFoodPatch): SavedFood {
        record("update", id, patch)
        return savedByUser[null].orEmpty().firstOrNull { it.id == id } ?: SavedFood(id = id, name = "")
    }

    override suspend fun delete(id: Long) { record("delete", id) }

    override suspend fun track(id: Long, date: LocalDate, idempotencyKey: String, quantity: Int): Entry {
        record("track", id, date, idempotencyKey, quantity); return trackResult.copy(date = date.toString())
    }

    override suspend fun barcode(code: String): BarcodeFood { record("barcode", code); return barcodeResult }

    override suspend fun estimate(imageDataUri: String, context: String?, idempotencyKey: String): Estimate {
        record("estimate", imageDataUri, context, idempotencyKey); return estimateResult
    }

    var describeResult = Estimate("Eggs and toast", 330, "medium", emptyMap())

    /** While set, a describe call waits for it: an answer can then land after the user left. */
    var describeGate: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    override suspend fun describe(description: String, idempotencyKey: String): Estimate {
        record("describe", description, idempotencyKey)
        describeGate?.await()
        return describeResult
    }
}

class FakeTodosApi : FakeBase(), TodosApi {
    val todos = mutableListOf<Todo>()
    var dayResult: List<TodoDayItem> = emptyList()
    private var nextId = 3000L

    override suspend fun list(): List<Todo> { record("list"); return todos.toList() }

    override suspend fun create(body: TodoInput, idempotencyKey: String): Todo {
        record("create", body, idempotencyKey)
        return Todo(nextId++, body.name, body.schedule, body.timeOfDay.orElse(null)).also { todos += it }
    }

    override suspend fun update(id: Long, patch: TodoPatch): Todo {
        record("update", id, patch); return todos.first { it.id == id }
    }

    override suspend fun delete(id: Long) { record("delete", id); todos.removeAll { it.id == id } }

    override suspend fun day(date: LocalDate, user: Long?): List<TodoDayItem> { record("day", date, user); return dayResult }

    override suspend fun setCompletion(id: Long, date: LocalDate, done: Boolean) { record("setCompletion", id, date, done) }
}

class FakeNotesApi : FakeBase(), NotesApi {
    val notes = mutableMapOf<String, String>()

    override suspend fun get(date: LocalDate, user: Long?): Note {
        record("get", date, user); return Note(date.toString(), notes[date.toString()].orEmpty())
    }

    override suspend fun put(date: LocalDate, content: String): Note {
        record("put", date, content); notes[date.toString()] = content; return Note(date.toString(), content)
    }
}

class FakePlanApi(var plan: Plan = Plan()) : FakeBase(), PlanApi {
    var budget = AppliedBudget(1800)
    override suspend fun plan(): Plan { record("plan"); return plan }
    override suspend fun putMetrics(m: PlanMetrics): Plan { record("putMetrics", m); return plan }
    override suspend fun clearMetrics() { record("clearMetrics") }
    override suspend fun putGoal(g: PlanGoalInput): Plan { record("putGoal", g); return plan }
    override suspend fun abandonGoal() { record("abandonGoal") }
    override suspend fun applyBudget(idempotencyKey: String): AppliedBudget { record("applyBudget", idempotencyKey); return budget }
}

class FakeLinksApi(var links: Links = Links()) : FakeBase(), LinksApi {
    override suspend fun links(): Links { record("links"); return links }

    override suspend fun request(email: String, idempotencyKey: String): LinkRequest {
        record("request", email, idempotencyKey); return LinkRequest(1, email)
    }

    override suspend fun accept(requestId: Long, idempotencyKey: String): Link {
        record("accept", requestId, idempotencyKey); return Link(userId = requestId, email = "")
    }

    override suspend fun dismiss(requestId: Long) { record("dismiss", requestId) }

    override suspend fun update(userId: Long, patch: LinkPatch): Link {
        record("update", userId, patch)
        return links.data.firstOrNull { it.userId == userId } ?: Link(userId = userId, email = "")
    }

    override suspend fun remove(userId: Long) { record("remove", userId) }
}

/** Emit into [flow] to deliver events to a collector. */
class FakeEventsApi : EventsApi {
    val flow = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 64)
    override fun events(): Flow<ServerEvent> = flow
}
