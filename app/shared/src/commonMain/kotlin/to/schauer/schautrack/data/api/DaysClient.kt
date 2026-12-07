package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Days
import kotlinx.datetime.LocalDate

class DaysClient(private val http: V1Http) : DaysApi {
    override suspend fun days(from: LocalDate, to: LocalDate, user: Long?): Days {
        val u = http.url("days") {
            addQueryParameter("from", from.toString())
            addQueryParameter("to", to.toString())
            user?.let { addQueryParameter("user", it.toString()) }
        }
        return ApiJson.decodeFromString(http.get(u))
    }
}
