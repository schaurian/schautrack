package to.schauer.schautrack.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.JsonObject
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.Entry
import to.schauer.schautrack.data.Estimate
import to.schauer.schautrack.data.Fixtures
import to.schauer.schautrack.data.Link
import to.schauer.schautrack.data.Me
import to.schauer.schautrack.data.SchautrackApi
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.Weight

@OptIn(ExperimentalCoroutinesApi::class)
class MainDispatcherRule : TestWatcher() {
    override fun starting(description: Description) = Dispatchers.setMain(UnconfinedTestDispatcher())
    override fun finished(description: Description) = Dispatchers.resetMain()
}

/** In-memory API. Records calls; [failNext] makes the next mutating call throw. */
class FakeApi(var me: Me = Fixtures.meObject()) : SchautrackApi {
    val entries = mutableListOf<Entry>()
    val weights = mutableListOf<Weight>()
    val created = mutableListOf<Pair<JsonObject, String>>()
    val patches = mutableListOf<Pair<Long, JsonObject>>()
    val settingsPatches = mutableListOf<JsonObject>()
    val dayQueries = mutableListOf<Pair<String, Long?>>()
    var failNext: ApiException? = null
    var estimateResult = Estimate("Soup", 320, "high", emptyMap())
    private var nextId = 100L

    private fun maybeFail() {
        failNext?.let { failNext = null; throw it }
    }

    override suspend fun me(): Me { maybeFail(); return me }

    override suspend fun entriesForDay(date: String, user: Long?): List<Entry> {
        dayQueries += date to user
        maybeFail()
        return entries.filter { it.date == date }
    }

    override suspend fun createEntry(body: JsonObject, idempotencyKey: String): Entry {
        created += body to idempotencyKey
        maybeFail()
        val date = body["date"].toString().trim('"')
        val cal = body["calories"]?.toString()?.toInt() ?: 0
        return Entry(nextId++, date, cal).also { entries += it }
    }

    override suspend fun updateEntry(id: Long, patch: JsonObject): Entry {
        patches += id to patch
        maybeFail()
        return entries.first { it.id == id }
    }

    override suspend fun deleteEntry(id: Long) { maybeFail(); entries.removeAll { it.id == id } }

    override suspend fun weights(user: Long?, limit: Int): List<Weight> { maybeFail(); return weights.sortedByDescending { it.date } }

    override suspend fun putWeight(date: String, weight: Double): Weight {
        maybeFail()
        weights.removeAll { it.date == date }
        return Weight(date, weight, "kg").also { weights += it }
    }

    override suspend fun deleteWeight(date: String) { maybeFail(); weights.removeAll { it.date == date } }

    override suspend fun updateSettings(patch: JsonObject): Me {
        settingsPatches += patch
        maybeFail()
        return me
    }

    override suspend fun links(): List<Link> { maybeFail(); return emptyList() }

    override suspend fun estimate(imageDataUri: String, context: String?): Estimate { maybeFail(); return estimateResult }
}

class FakeStore(override var serverUrl: String = "https://production.schautrack.com") : SessionStore {
    var saved: Session? = null
    var cleared = false
    override var themePref: String = "system"
    override var darkBase: String = "#1A1A1A"
    override var lastScopes: List<String> = emptyList()
    override fun load() = saved
    override fun save(session: Session) { saved = session; serverUrl = session.serverUrl }
    override fun clear() { saved = null; cleared = true; lastScopes = emptyList() }
}
