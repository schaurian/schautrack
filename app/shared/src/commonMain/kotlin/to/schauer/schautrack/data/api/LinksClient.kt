package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.encodeBody

class LinksClient(private val http: V1Http) : LinksApi {
    override suspend fun links(): Links = ApiJson.decodeFromString(http.get(http.url("links")))

    override suspend fun request(email: String, idempotencyKey: String): LinkRequest {
        val body = buildJsonObject { put("email", JsonPrimitive(email.trim())) }
        return ApiJson.decodeFromString(http.send("POST", http.url("link-requests"), body.toString(), idempotencyKey))
    }

    override suspend fun accept(requestId: Long, idempotencyKey: String): Link =
        ApiJson.decodeFromString(http.send("POST", http.url("link-requests/$requestId/accept"), null, idempotencyKey))

    override suspend fun dismiss(requestId: Long) {
        http.send("DELETE", http.url("link-requests/$requestId"), null)
    }

    override suspend fun update(userId: Long, patch: LinkPatch): Link =
        ApiJson.decodeFromString(http.send("PATCH", http.url("links/$userId"), encodeBody(patch)))

    override suspend fun remove(userId: Long) {
        http.send("DELETE", http.url("links/$userId"), null)
    }
}
