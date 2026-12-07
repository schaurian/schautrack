package to.schauer.schautrack.data.api

import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.SessionHttp
import to.schauer.schautrack.data.model.AdminOverview
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.Invite

class AdminClient(private val http: SessionHttp) : AdminApi {
    override suspend fun overview(sort: AdminSort, page: Int): AdminOverview {
        val json = http.getJson("api/admin") {
            sort.sort?.let { addQueryParameter("sort", it) }
            sort.order?.let { addQueryParameter("order", it) }
            addQueryParameter("limit", AdminApi.PAGE_SIZE.toString())
            addQueryParameter("offset", (page.coerceAtLeast(0) * AdminApi.PAGE_SIZE).toString())
        }
        return ApiJson.decodeFromJsonElement(AdminOverview.serializer(), json)
    }

    override suspend fun deleteUser(id: Long) {
        http.postJson("admin/users/$id/delete")
    }

    // "(unset)" on the web is a Select sentinel that Admin.tsx turns into ""
    // before sending; the server stores "" and its readers treat it as not set
    // (admin_settings.go isSet, the AI and SMTP lookups). Send what the web sends.
    override suspend fun saveSettings(values: Map<String, String?>) {
        val settings = JsonObject(values.mapValues { (_, v) -> JsonPrimitive(v ?: UNSET) })
        http.postJson("admin/settings", JsonObject(mapOf("settings" to settings)).toString())
    }

    override suspend fun invites(): List<Invite> =
        (http.getJson("admin/invites")["invites"] as? JsonArray)
            ?.let { ApiJson.decodeFromJsonElement(ListSerializer(Invite.serializer()), it) }.orEmpty()

    override suspend fun createInvite(email: String?): Invite {
        // The web leaves the key out for an open invite.
        val body = JsonObject(email?.trim()?.takeIf { it.isNotEmpty() }?.let { mapOf("email" to JsonPrimitive(it)) }.orEmpty())
        val r = http.postJson("admin/invites", body.toString())
        return ApiJson.decodeFromJsonElement(Invite.serializer(), r["invite"] ?: JsonObject(emptyMap()))
    }

    override suspend fun deleteInvite(id: Long) {
        http.postJson("admin/invites/$id/delete")
    }

    companion object {
        /** What "unset" is on the wire. */
        const val UNSET = ""
    }
}
