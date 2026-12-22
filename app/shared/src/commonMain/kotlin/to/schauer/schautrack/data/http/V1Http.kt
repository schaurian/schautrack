package to.schauer.schautrack.data.http

import kotlinx.coroutines.delay
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import to.schauer.schautrack.data.http.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.NetworkMessage
import to.schauer.schautrack.data.NoServer
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.InvalidParam

/**
 * `/api/v1` over the [HttpTransport] with a bearer token. Errors are RFC 9457 problem
 * documents and become [ApiException] (status, type, detail, invalid_params).
 * A 401 calls [onUnauthorized] (the token is revoked or expired) before it is
 * thrown.
 *
 * A POST that carries an `Idempotency-Key` is retried once after a transport
 * failure (a timeout leaves "did it land?" open) with the SAME key, so the
 * server replays the first result instead of creating a second record.
 */
class V1Http(
    baseUrl: String,
    private val token: String,
    http: HttpTransport,
    private val onUnauthorized: () -> Unit = {},
) {
    val transport: HttpTransport = http
    /** Null when [baseUrl] is no http(s) URL (an empty stored server): calls then fail, construction never does. */
    private val v1: HttpUrl? = serverBase(baseUrl, "api/v1/")

    fun url(path: String, build: HttpUrl.Builder.() -> Unit = {}): HttpUrl =
        (v1 ?: throw NoServer.exception()).newBuilder().addPathSegments(path).apply(build).build()

    suspend fun get(url: HttpUrl): String = send("GET", url, null)

    /** The bearer header, for callers that build their own request (the event stream). */
    fun authorization(): Pair<String, String> = "Authorization" to "Bearer $token"

    /** Reports a 401 seen outside [send] (the event stream). */
    fun unauthorized() = onUnauthorized()

    suspend fun send(method: String, url: HttpUrl, json: String?, idempotencyKey: String? = null, readTimeoutMs: Long? = null): String {
        val body: RequestBody? = json?.toRequestBody(JSON_MEDIA)
            ?: if (method == "POST" || method == "PUT" || method == "PATCH") ByteArray(0).toRequestBody(JSON_MEDIA) else null
        val headers = buildList {
            add("Authorization" to "Bearer $token")
            add("Accept" to "application/json")
            if (idempotencyKey != null) add("Idempotency-Key" to idempotencyKey)
        }
        val request = HttpCall(method, url, headers, body, readTimeoutMs)
        if (idempotencyKey == null) {
            try {
                return execute(request)
            } catch (_: TransportFailure) {
                throw NetworkMessage.exception()
            }
        }
        // A keyed write retries after a transport failure, after a pause: an immediate retry
        // met the server still running the first one ("still in progress", 409), so it also
        // waits that out a few times before giving up.
        var failures = 0
        var waits = 0
        while (true) {
            try {
                return execute(request)
            } catch (_: TransportFailure) {
                if (++failures > KEYED_RETRIES) throw NetworkMessage.exception()
            } catch (e: ApiException) {
                if (!e.isStillInProgress() || ++waits > IN_PROGRESS_WAITS) throw e
            }
            delay(RETRY_DELAY_MS)
        }
    }

    /**
     * Decodes a 2xx body. Something in front of the server (a proxy's error page, a login
     * portal, an empty 200) is not this API's answer: an [ApiException] the screens show,
     * never a SerializationException that crashed the app on every launch.
     */
    inline fun <reified T> decode(text: String): T =
        try {
            ApiJson.decodeFromString<T>(text)
        } catch (_: IllegalArgumentException) { // SerializationException is one
            throw ApiException(0, null, NOT_THIS_API)
        }

    private suspend fun execute(request: HttpCall): String {
        val r = transport.execute(request)
        val text = r.string()
        if (r.code == 401) {
            onUnauthorized()
        }
        if (!r.isSuccessful) throw problem(r.code, text)
        return text
    }

    companion object {
        /** Retries of a keyed POST after a transport failure. */
        const val KEYED_RETRIES = 1

        /** How often a keyed write waits out the server's "still in progress" 409. */
        const val IN_PROGRESS_WAITS = 3

        /** The pause before a keyed write is sent again. */
        const val RETRY_DELAY_MS = 1_500L

        const val NOT_THIS_API = "This does not look like a Schautrack server."

        /** The idempotency layer's 409 for a key whose first request is still running. */
        fun ApiException.isStillInProgress(): Boolean = status == 409 && message?.contains("still in progress") == true

        /** Turns an error response into an [ApiException], reading RFC 9457 fields when present. */
        fun problem(status: Int, body: String): ApiException {
            val obj = runCatching { ApiJson.parseToJsonElement(body).jsonObject }.getOrNull()
            val type = obj?.string("type")
            val message = obj?.string("detail") ?: obj?.string("title") ?: obj?.string("error")
                ?: when (status) {
                    401 -> "Your session has expired. Please sign in again."
                    403 -> "Not allowed."
                    404 -> "Not found."
                    429 -> "Too many requests. Please wait a moment."
                    else -> "The server answered $status."
                }
            val params = (obj?.get("invalid_params") as? JsonArray)?.mapNotNull { p ->
                val o = p as? JsonObject ?: return@mapNotNull null
                InvalidParam(o.string("name").orEmpty(), o.string("reason").orEmpty())
            }.orEmpty()
            return ApiException(status, type, message, params)
        }

        private fun JsonObject.string(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }
    }
}
