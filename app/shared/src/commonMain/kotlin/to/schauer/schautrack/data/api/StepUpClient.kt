package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import to.schauer.schautrack.data.http.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.http.JSON_MEDIA
import to.schauer.schautrack.data.http.SessionHttp

/** Confirms identity for the S+ calls (the session must already be signed in). */
class StepUpClient(private val http: SessionHttp) : StepUpApi {
    override suspend fun password(password: String, totp: String?) {
        val body = buildJsonObject {
            put("password", JsonPrimitive(password))
            totp?.trim()?.takeIf { it.isNotEmpty() }?.let { put("token", JsonPrimitive(it)) }
        }
        http.postJson("api/auth/step-up", body.toString())
    }

    override suspend fun passkeyBegin(): String =
        SessionAuthClient.unwrapPublicKey(http.postJson("api/auth/step-up/passkey/begin"))

    override suspend fun passkeyFinish(responseJson: String) {
        http.call("POST", http.url("api/auth/step-up/passkey/finish"), responseJson.toRequestBody(JSON_MEDIA))
    }
}
