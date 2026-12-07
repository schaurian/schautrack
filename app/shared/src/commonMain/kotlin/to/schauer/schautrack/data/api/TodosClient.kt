package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.data.model.TodoDayList
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.TodoList
import to.schauer.schautrack.data.model.TodoPatch
import to.schauer.schautrack.data.model.encodeBody
import kotlinx.datetime.LocalDate

class TodosClient(private val http: V1Http) : TodosApi {
    override suspend fun list(): List<Todo> = ApiJson.decodeFromString<TodoList>(http.get(http.url("todos"))).data

    override suspend fun create(body: TodoInput, idempotencyKey: String): Todo =
        ApiJson.decodeFromString(http.send("POST", http.url("todos"), encodeBody(body), idempotencyKey))

    override suspend fun update(id: Long, patch: TodoPatch): Todo =
        ApiJson.decodeFromString(http.send("PATCH", http.url("todos/$id"), encodeBody(patch)))

    override suspend fun delete(id: Long) {
        http.send("DELETE", http.url("todos/$id"), null)
    }

    override suspend fun day(date: LocalDate, user: Long?): List<TodoDayItem> {
        val u = http.url("todos/day/$date") { user?.let { addQueryParameter("user", it.toString()) } }
        return ApiJson.decodeFromString<TodoDayList>(http.get(u)).data
    }

    override suspend fun setCompletion(id: Long, date: LocalDate, done: Boolean) {
        // States the result rather than toggling, so a retry cannot undo itself.
        val body = buildJsonObject { put("completed", JsonPrimitive(done)) }
        http.send("PUT", http.url("todos/$id/completions/$date"), body.toString())
    }
}
