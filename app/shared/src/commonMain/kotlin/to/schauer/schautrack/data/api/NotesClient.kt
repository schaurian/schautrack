package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Note
import kotlinx.datetime.LocalDate

class NotesClient(private val http: V1Http) : NotesApi {
    override suspend fun get(date: LocalDate, user: Long?): Note {
        val u = http.url("notes/$date") { user?.let { addQueryParameter("user", it.toString()) } }
        return ApiJson.decodeFromString(http.get(u))
    }

    override suspend fun put(date: LocalDate, content: String): Note {
        val body = buildJsonObject { put("content", JsonPrimitive(content)) }
        return ApiJson.decodeFromString(http.send("PUT", http.url("notes/$date"), body.toString()))
    }
}
