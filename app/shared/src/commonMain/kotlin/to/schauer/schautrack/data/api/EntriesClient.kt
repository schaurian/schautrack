package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.EntryList
import to.schauer.schautrack.data.model.EntryPatch
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.encodeBody
import kotlinx.datetime.LocalDate

class EntriesClient(private val http: V1Http) : EntriesApi {
    override suspend fun list(date: LocalDate, user: Long?): List<Entry> {
        // Follow every page: a day's totals are wrong if a page is dropped.
        val all = mutableListOf<Entry>()
        var cursor: String? = null
        do {
            val u = http.url("entries") {
                addQueryParameter("date", date.toString())
                addQueryParameter("limit", "200")
                user?.let { addQueryParameter("user", it.toString()) }
                cursor?.let { addQueryParameter("cursor", it) }
            }
            val page: EntryList = ApiJson.decodeFromString(http.get(u))
            all += page.data
            cursor = page.nextCursor.takeIf { page.hasMore }
        } while (cursor != null)
        return all
    }

    override suspend fun create(body: EntryCreate, idempotencyKey: String): Entry =
        ApiJson.decodeFromString(http.send("POST", http.url("entries"), encodeBody(body), idempotencyKey))

    override suspend fun update(id: Long, patch: EntryPatch): Entry =
        ApiJson.decodeFromString(http.send("PATCH", http.url("entries/$id"), encodeBody(patch)))

    override suspend fun delete(id: Long) {
        http.send("DELETE", http.url("entries/$id"), null)
    }

    override suspend fun saveAsFood(id: Long, idempotencyKey: String): SavedFood =
        ApiJson.decodeFromString(http.send("POST", http.url("entries/$id/save-as-food"), null, idempotencyKey))
}
