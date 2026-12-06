package to.schauer.schautrack.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import kotlin.math.roundToInt

/**
 * A failed API call. [status] is the HTTP status (0 for a transport failure);
 * [problemType] the RFC 9457 `type` URI when the server sent one. [message] is
 * safe to show to the user.
 */
open class ApiException(
    val status: Int,
    val problemType: String?,
    message: String,
    /** RFC 9457 `invalid_params` of a 422: which fields were rejected, and why. */
    val invalidParams: List<InvalidParam> = emptyList(),
) : IOException(message) {
    val isUnauthorized: Boolean get() = status == 401

    /** The last path segment of [problemType], e.g. `no-current-weight`; stable, so branch on it. */
    val problem: String? get() = problemType?.substringAfterLast('/')
}

/** One rejected field of a validation problem. */
data class InvalidParam(val name: String, val reason: String)

/** The `/api/v1` operations the app uses. Faked in ViewModel tests. */
interface SchautrackApi {
    suspend fun me(): Me
    suspend fun entriesForDay(date: String, user: Long? = null): List<Entry>
    suspend fun createEntry(body: JsonObject, idempotencyKey: String): Entry
    suspend fun updateEntry(id: Long, patch: JsonObject): Entry
    suspend fun deleteEntry(id: Long)
    suspend fun weights(user: Long? = null, limit: Int = 90): List<Weight>
    suspend fun putWeight(date: String, weight: Double): Weight
    suspend fun deleteWeight(date: String)
    suspend fun updateSettings(patch: JsonObject): Me
    suspend fun links(): List<Link>
    suspend fun estimate(imageDataUri: String, context: String?): Estimate
}

private val JSON_TYPE = "application/json".toMediaType()

/**
 * `/api/v1` over OkHttp, authenticated by a personal access token. All calls
 * run on [Dispatchers.IO]. Errors become [ApiException] with the problem
 * document's `detail` (or `title`) as the message.
 */
class ApiClient(
    baseUrl: String,
    private val token: String,
    private val http: OkHttpClient,
) : SchautrackApi {

    private val v1: HttpUrl = "${baseUrl.trimEnd('/')}/api/v1/".toHttpUrl()

    override suspend fun me(): Me = ApiJson.decodeFromString(call(get(url("me"))))

    override suspend fun entriesForDay(date: String, user: Long?): List<Entry> {
        // Follow every page: a day's totals are wrong if a page is dropped.
        val all = mutableListOf<Entry>()
        var cursor: String? = null
        do {
            val u = url("entries") {
                addQueryParameter("date", date)
                addQueryParameter("limit", "200")
                user?.let { addQueryParameter("user", it.toString()) }
                cursor?.let { addQueryParameter("cursor", it) }
            }
            val page: EntryList = ApiJson.decodeFromString(call(get(u)))
            all += page.data
            cursor = page.nextCursor.takeIf { page.hasMore }
        } while (cursor != null)
        return all
    }

    override suspend fun createEntry(body: JsonObject, idempotencyKey: String): Entry {
        val req = Request.Builder().url(url("entries"))
            .header("Idempotency-Key", idempotencyKey)
            .post(body.toString().toRequestBody(JSON_TYPE))
        return ApiJson.decodeFromString(call(req))
    }

    override suspend fun updateEntry(id: Long, patch: JsonObject): Entry {
        val req = Request.Builder().url(url("entries/$id")).patch(patch.toString().toRequestBody(JSON_TYPE))
        return ApiJson.decodeFromString(call(req))
    }

    override suspend fun deleteEntry(id: Long) {
        call(Request.Builder().url(url("entries/$id")).delete())
    }

    override suspend fun weights(user: Long?, limit: Int): List<Weight> {
        val u = url("weight") {
            addQueryParameter("limit", limit.coerceIn(1, 200).toString())
            user?.let { addQueryParameter("user", it.toString()) }
        }
        return ApiJson.decodeFromString<WeightList>(call(get(u))).data
    }

    override suspend fun putWeight(date: String, weight: Double): Weight {
        val body = buildJsonObject { put("weight", JsonPrimitive(weight)) }
        val req = Request.Builder().url(url("weight/$date")).put(body.toString().toRequestBody(JSON_TYPE))
        return ApiJson.decodeFromString(call(req))
    }

    override suspend fun deleteWeight(date: String) {
        call(Request.Builder().url(url("weight/$date")).delete())
    }

    override suspend fun updateSettings(patch: JsonObject): Me {
        val req = Request.Builder().url(url("me")).patch(patch.toString().toRequestBody(JSON_TYPE))
        return ApiJson.decodeFromString(call(req))
    }

    override suspend fun links(): List<Link> = ApiJson.decodeFromString<LinkList>(call(get(url("links")))).data

    override suspend fun estimate(imageDataUri: String, context: String?): Estimate {
        // No Idempotency-Key here: the docs disagree on whether this endpoint
        // honours or rejects it, and leaving it out is correct either way.
        val body = buildJsonObject {
            put("image", JsonPrimitive(imageDataUri))
            context?.trim()?.takeIf { it.isNotEmpty() }?.let { put("context", JsonPrimitive(it)) }
        }
        val req = Request.Builder().url(url("ai/estimate")).post(body.toString().toRequestBody(JSON_TYPE))
        return parseEstimate(ApiJson.parseToJsonElement(call(req)).jsonObject)
    }

    private fun get(u: HttpUrl) = Request.Builder().url(u).get()

    private fun url(path: String, build: HttpUrl.Builder.() -> Unit = {}): HttpUrl =
        v1.newBuilder().addPathSegments(path).apply(build).build()

    private suspend fun call(builder: Request.Builder): String = withContext(Dispatchers.IO) {
        val request = builder
            .header("Authorization", "Bearer $token")
            .header("Accept", "application/json")
            .build()
        val response = try {
            http.newCall(request).execute()
        } catch (e: IOException) {
            throw ApiException(0, null, "Could not reach the server: ${e.message ?: e.javaClass.simpleName}")
        }
        response.use { r ->
            val text = r.body.string()
            if (!r.isSuccessful) throw problem(r.code, text)
            text
        }
    }

    companion object {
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
            return ApiException(status, type, message)
        }

        /** Lenient read of the free-form estimate (`{food, calories, confidence, macros:{protein,…}}`). */
        fun parseEstimate(obj: JsonObject): Estimate {
            val macrosObj = (obj["macros"] as? JsonObject)
            val macros = buildMap {
                if (macrosObj != null) {
                    for (kind in MacroKind.entries) {
                        val v = macrosObj[kind.estimateKey] ?: macrosObj[kind.key]
                        v.number()?.let { put(kind, it.roundToInt()) }
                    }
                }
            }
            return Estimate(
                food = obj.string("food"),
                calories = obj["calories"].number()?.roundToInt(),
                confidence = obj.string("confidence"),
                macros = macros,
            )
        }

        private fun JsonObject.string(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }

        private fun JsonElement?.number(): Double? {
            val p = this as? JsonPrimitive ?: return null
            return p.doubleOrNull ?: p.intOrNull?.toDouble() ?: p.contentOrNull?.toDoubleOrNull()
        }
    }
}

/** JSON helper for settings patches. */
fun settingsPatch(dailyGoal: Int?, clearGoal: Boolean, weightUnit: String?, timezone: String?): JsonObject =
    buildJsonObject {
        if (clearGoal) put("daily_goal", kotlinx.serialization.json.JsonNull)
        else dailyGoal?.let { put("daily_goal", JsonPrimitive(it)) }
        weightUnit?.let { put("weight_unit", JsonPrimitive(it)) }
        timezone?.let { put("timezone", JsonPrimitive(it)) }
    }
