package to.schauer.schautrack.data.http

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.InvalidParam
import java.io.IOException

internal val JSON_MEDIA = "application/json".toMediaType()

/**
 * `/api/v1` over OkHttp with a bearer token. Errors are RFC 9457 problem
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
    http: OkHttpClient,
    private val onUnauthorized: () -> Unit = {},
) {
    val client: OkHttpClient = http
    val v1: HttpUrl = "${baseUrl.trimEnd('/')}/api/v1/".toHttpUrl()

    fun url(path: String, build: HttpUrl.Builder.() -> Unit = {}): HttpUrl =
        v1.newBuilder().addPathSegments(path).apply(build).build()

    suspend fun get(url: HttpUrl): String = send("GET", url, null)

    /** Adds the bearer token, for callers that build their own request (the event stream). */
    fun authorize(builder: Request.Builder): Request.Builder = builder.header("Authorization", "Bearer $token")

    /** Reports a 401 seen outside [send] (the event stream). */
    fun unauthorized() = onUnauthorized()

    suspend fun send(method: String, url: HttpUrl, json: String?, idempotencyKey: String? = null): String {
        val body: RequestBody? = json?.toRequestBody(JSON_MEDIA)
            ?: if (method == "POST" || method == "PUT" || method == "PATCH") ByteArray(0).toRequestBody(JSON_MEDIA) else null
        val request = Request.Builder().url(url).method(method, body)
            .header("Authorization", "Bearer $token")
            .header("Accept", "application/json")
            .apply { if (idempotencyKey != null) header("Idempotency-Key", idempotencyKey) }
            .build()
        val attempts = if (idempotencyKey != null) 1 + KEYED_RETRIES else 1
        var lastError: IOException? = null
        for (attempt in 0 until attempts) {
            try {
                return execute(request)
            } catch (e: TransportException) {
                lastError = e.cause as? IOException ?: e
            }
        }
        val e = lastError
        throw ApiException(0, null, "Could not reach the server: ${e?.message ?: e?.javaClass?.simpleName}")
    }

    /** Internal marker so a transport failure is told apart from an HTTP error. */
    private class TransportException(cause: IOException) : IOException(cause)

    private suspend fun execute(request: Request): String = withContext(Dispatchers.IO) {
        val response = try {
            client.newCall(request).execute()
        } catch (e: IOException) {
            throw TransportException(e)
        }
        response.use { r ->
            val text = try {
                r.body.string()
            } catch (e: IOException) {
                throw TransportException(e)
            }
            if (r.code == 401) {
                onUnauthorized()
            }
            if (!r.isSuccessful) throw problem(r.code, text)
            text
        }
    }

    companion object {
        /** Retries of a keyed POST after a transport failure. */
        const val KEYED_RETRIES = 1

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
