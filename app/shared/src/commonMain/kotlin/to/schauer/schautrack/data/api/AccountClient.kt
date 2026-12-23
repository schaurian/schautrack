package to.schauer.schautrack.data.api

import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import to.schauer.schautrack.data.http.MultipartForm
import to.schauer.schautrack.data.http.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.data.http.JSON_MEDIA
import to.schauer.schautrack.data.http.SessionHttp
import to.schauer.schautrack.data.http.Timeouts
import to.schauer.schautrack.data.model.AccountSettings
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.ImportReport
import to.schauer.schautrack.data.model.OidcAccount
import to.schauer.schautrack.data.model.Passkey
import to.schauer.schautrack.data.model.SessionUser
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.data.model.TotpSetup
import to.schauer.schautrack.data.model.encodeBody

class AccountClient(private val http: SessionHttp) : AccountApi {

    override suspend fun settings(): AccountSettings {
        val s = http.getJson("api/settings")
        val me = http.getJson("api/me")
        return AccountSettings(
            // /api/settings' user lacks passkeyCount and hasGlobalAiConfig, which
            // only /api/me's carries: overlay the two, /api/settings winning.
            user = ApiJson.decodeFromJsonElement(SessionUser.serializer(), JsonObject(me["user"].obj() + s["user"].obj())),
            isAdmin = (me["isAdmin"] as? JsonPrimitive)?.booleanOrNull == true,
            hasTempSecret = (s["hasTempSecret"] as? JsonPrimitive)?.booleanOrNull == true,
            oidcAccounts = s["oidcAccounts"].listOf(OidcAccount.serializer()),
            timezones = s["timezones"].listOf(String.serializer()),
        )
    }

    override suspend fun requestEmailChange(email: String) {
        http.postJson("settings/email/request", obj("new_email" to JsonPrimitive(email.trim())))
    }

    override suspend fun verifyEmailChange(code: String) {
        http.postJson("settings/email/verify", obj("code" to JsonPrimitive(code.trim())))
    }

    override suspend fun cancelEmailChange() {
        http.postJson("settings/email/cancel")
    }

    override suspend fun changePassword(new: String, confirm: String) {
        http.postJson("settings/password", obj("new_password" to JsonPrimitive(new), "confirm_password" to JsonPrimitive(confirm)))
    }

    override suspend fun totpSetup(): TotpSetup =
        ApiJson.decodeFromJsonElement(TotpSetup.serializer(), http.postJson("2fa/setup"))

    override suspend fun totpCancel() {
        http.postJson("2fa/cancel")
    }

    override suspend fun totpEnable(code: String): List<String> =
        http.postJson("2fa/enable", obj("token" to JsonPrimitive(code.trim())))["backupCodes"].listOf(String.serializer())

    override suspend fun totpDisable() {
        http.postJson("2fa/disable")
    }

    override suspend fun backupCodes(): List<String> =
        http.postJson("2fa/backup-codes")["backupCodes"].listOf(String.serializer())

    override suspend fun passkeys(): List<Passkey> = http.getJson("passkeys/list")["passkeys"].listOf(Passkey.serializer())

    override suspend fun passkeyRegisterBegin(): String =
        SessionAuthClient.unwrapPublicKey(http.postJson("passkeys/register/begin"))

    override suspend fun passkeyRegisterFinish(name: String, responseJson: String) {
        val url = http.url("passkeys/register/finish") { addQueryParameter("name", name) }
        http.call("POST", url, responseJson.toRequestBody(JSON_MEDIA))
    }

    override suspend fun passkeyRename(id: Long, name: String) {
        http.postJson("passkeys/rename", obj("id" to JsonPrimitive(id), "name" to JsonPrimitive(name)))
    }

    override suspend fun passkeyDelete(id: Long) {
        http.postJson("passkeys/delete", obj("id" to JsonPrimitive(id)))
    }

    override suspend fun oidcLinkBegin() {
        http.postJson("auth/oidc/link")
    }

    override suspend fun oidcUnlink(accountId: Long) {
        http.postJson("settings/oidc/unlink", obj("id" to JsonPrimitive(accountId)))
    }

    override suspend fun tokens(): TokenList = ApiJson.decodeFromJsonElement(TokenList.serializer(), http.getJson("api/tokens"))

    override suspend fun createToken(name: String, scopes: List<String>, expiresInDays: Int?): MintedToken {
        val body = obj(
            "name" to JsonPrimitive(name),
            "scopes" to JsonArray(scopes.map { JsonPrimitive(it) }),
            "expires_in_days" to (expiresInDays?.let { JsonPrimitive(it) } ?: JsonNull),
        )
        return SessionAuthClient.mintedOf(http.postJson("api/tokens", body))
    }

    override suspend fun deleteToken(id: Long) {
        http.postJson("api/tokens/$id/delete")
    }

    override suspend fun export(sink: ExportSink) {
        val bytes = http.stream("POST", http.url("settings/export"), "{}".toRequestBody(JSON_MEDIA), Timeouts.LONG_READ_MS) { r -> r.body }
        var i = 0
        while (i < bytes.size) {
            val end = minOf(bytes.size, i + CHUNK)
            sink.write(bytes.copyOfRange(i, end))
            i = end
        }
    }

    override suspend fun import(file: ByteArray, dryRun: Boolean): ImportReport {
        val body = MultipartForm()
            .file("import_file", "schautrack-import.json", "application/json", file)
            .apply { if (dryRun) field("dry_run", "true") }
            .build()
        val r = http.call("POST", http.url("settings/import"), body, Timeouts.LONG_READ_MS)
        return ApiJson.decodeFromJsonElement(ImportReport.serializer(), r.json ?: JsonObject(emptyMap()))
    }

    override suspend fun deleteAccount() {
        http.postJson("delete")
    }

    override suspend fun aiSettings(body: AiSettingsInput) {
        http.postJson("settings/ai", encodeBody(body))
    }

    override suspend fun logout() {
        http.postJson("api/auth/logout")
    }

    private companion object {
        const val CHUNK = 64 * 1024
    }

    private fun JsonElement?.obj(): Map<String, JsonElement> = (this as? JsonObject).orEmpty()

    private fun obj(vararg pairs: Pair<String, JsonElement>): String = JsonObject(mapOf(*pairs)).toString()

    private fun <T> JsonElement?.listOf(ser: kotlinx.serialization.KSerializer<T>): List<T> =
        (this as? JsonArray)?.let { ApiJson.decodeFromJsonElement(ListSerializer(ser), it) }.orEmpty()

}
