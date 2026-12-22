package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.data.model.WeightInput
import to.schauer.schautrack.data.model.WeightList
import to.schauer.schautrack.data.model.encodeBody
import kotlinx.datetime.LocalDate

class WeightClient(private val http: V1Http) : WeightApi {
    override suspend fun list(user: Long?, limit: Int, to: LocalDate?): List<Weight> {
        // The endpoint pages at 200; follow pages until [limit] readings are in.
        val all = mutableListOf<Weight>()
        var cursor: String? = null
        do {
            val u = http.url("weight") {
                addQueryParameter("limit", (limit - all.size).coerceIn(1, 200).toString())
                user?.let { addQueryParameter("user", it.toString()) }
                to?.let { addQueryParameter("to", it.toString()) }
                cursor?.let { addQueryParameter("cursor", it) }
            }
            val page: WeightList = ApiJson.decodeFromString(http.get(u))
            all += page.data
            cursor = page.nextCursor.takeIf { page.hasMore && all.size < limit }
        } while (cursor != null)
        return all.take(limit)
    }

    override suspend fun put(date: LocalDate, weight: Double, bodyFat: Optional<Double>): Weight =
        ApiJson.decodeFromString(http.send("PUT", http.url("weight/$date"), encodeBody(WeightInput(weight, bodyFat))))

    override suspend fun delete(date: LocalDate) {
        http.send("DELETE", http.url("weight/$date"), null)
    }
}
