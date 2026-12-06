package to.schauer.schautrack.data.http

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import java.io.IOException

/** One way to confirm identity again, as the server's step-up 403 lists them. */
enum class StepUpMethod(val wire: String) {
    Password("password"), Passkey("passkey"), Oidc("oidc");

    companion object {
        fun of(wire: String): StepUpMethod? = entries.firstOrNull { it.wire == wire }
    }
}

/**
 * The server wants the user to confirm their identity before this call
 * (403 `{requireStepUp:true, methods, totpRequired}`). Complete step-up via
 * StepUpApi, then retry the call once.
 */
class StepUpRequired(
    val methods: Set<StepUpMethod>,
    val totpRequired: Boolean,
) : ApiException(403, null, "Please confirm it's you to continue.")

/** The session cookie is gone or expired (401, or a redirect to /login): sign in again. */
class SessionExpired(message: String = "Your session has expired. Please sign in again.") :
    ApiException(401, null, message)

/** A session-surface response read without the error mapping (pre-auth flows encode outcomes in 4xx). */
class SessionResponse(val status: Int, val json: JsonObject?) {
    val ok: Boolean get() = status in 200..299 && json?.get("ok")?.let { (it as? JsonPrimitive)?.booleanOrNull } != false
    val error: String? get() = json.str("error")

    fun str(key: String): String? = json.str(key)
    fun flag(key: String): Boolean = (json?.get(key) as? JsonPrimitive)?.booleanOrNull == true
    fun int(key: String): Int? = (json?.get(key) as? JsonPrimitive)?.contentOrNull?.toDoubleOrNull()?.toInt()
}

private fun JsonObject?.str(key: String): String? =
    (this?.get(key) as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }

/**
 * Cookies for one server, seeded from the persisted session cookie
 * (`name=value`). When the server rotates or drops the session cookie,
 * [onSessionCookie] gets the new value (or null) so it can be persisted.
 */
class SessionCookieJar(
    baseUrl: HttpUrl,
    initial: String?,
    private val onSessionCookie: (String?) -> Unit = {},
) : CookieJar {
    private val cookies = mutableMapOf<String, Cookie>()

    init {
        if (initial != null && '=' in initial) {
            val (name, value) = initial.split("=", limit = 2)
            cookies[name] = Cookie.Builder().name(name).value(value).hostOnlyDomain(baseUrl.host).path("/").build()
        }
    }

    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        var changed = false
        var session: String? = null
        synchronized(this) {
            for (c in cookies) {
                val before = this.cookies[c.name]
                if (c.expiresAt < System.currentTimeMillis()) {
                    if (this.cookies.remove(c.name) != null && c.name == SESSION_COOKIE) changed = true
                } else {
                    this.cookies[c.name] = c
                    if (c.name == SESSION_COOKIE && before?.value != c.value) changed = true
                }
            }
            session = this.cookies[SESSION_COOKIE]?.let { "${it.name}=${it.value}" }
        }
        if (changed) onSessionCookie(session)
    }

    @Synchronized
    override fun loadForRequest(url: HttpUrl): List<Cookie> = cookies.values.filter { it.matches(url) }

    /** The current session cookie as `name=value`. */
    @Synchronized
    fun sessionCookie(): String? = cookies[SESSION_COOKIE]?.let { "${it.name}=${it.value}" }

    @Synchronized
    fun clear() = cookies.clear()

    companion object {
        const val SESSION_COOKIE = "schautrack.sid"
    }
}

/**
 * The session surface the web app uses: cookie auth, `X-CSRF-Token` from
 * `GET /api/csrf` on every non-GET, and these error rules:
 *
 * - 403 `{requireStepUp:true}` → [StepUpRequired];
 * - 403 "Invalid CSRF token" on a write → refetch the token ONCE (keeping the
 *   cookie, so a signed-in session survives) and retry; a second 403 → [ApiException];
 * - 401, or a redirect to `/login` → [SessionExpired]. Except on the step-up
 *   endpoints, where 401 means "wrong password/code" and only `lockout:true`
 *   ends the session;
 * - any other non-2xx, or `{ok:false,error}` → [ApiException] with the server's text.
 *
 * Redirects are never followed: a 302 to /login must surface, not be fetched.
 */
class SessionHttp(
    baseUrl: String,
    http: OkHttpClient,
    val cookies: SessionCookieJar,
) {
    val base: HttpUrl = baseUrl.trimEnd('/').toHttpUrl()
    private val client = http.newBuilder()
        .cookieJar(cookies)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    @Volatile
    private var csrf: String? = null

    fun url(path: String, build: HttpUrl.Builder.() -> Unit = {}): HttpUrl =
        base.newBuilder().addPathSegments(path.trimStart('/')).apply(build).build()

    /** GET, mapped: returns the JSON object of a 2xx. */
    suspend fun getJson(path: String, build: HttpUrl.Builder.() -> Unit = {}): JsonObject =
        call("GET", url(path, build), null).json ?: JsonObject(emptyMap())

    /** POST a JSON body, mapped. */
    suspend fun postJson(path: String, json: String? = null, build: HttpUrl.Builder.() -> Unit = {}): JsonObject =
        call("POST", url(path, build), (json ?: "{}").toRequestBody(JSON_MEDIA)).json ?: JsonObject(emptyMap())

    /** POST without the 401/`ok:false` mapping, for pre-auth flows (login, register, …). CSRF and step-up still apply. */
    suspend fun postRaw(path: String, json: String?): SessionResponse =
        exchange("POST", url(path), (json ?: "{}").toRequestBody(JSON_MEDIA), mapped = false) { it.readJson() }

    /** GET without the mapping. */
    suspend fun getRaw(path: String): SessionResponse =
        exchange("GET", url(path), null, mapped = false) { it.readJson() }

    /** A mapped call with any body. */
    suspend fun call(method: String, url: HttpUrl, body: RequestBody?): SessionResponse =
        exchange(method, url, body, mapped = true) { it.readJson() }

    /**
     * A mapped call whose successful response is handed to [consume] unread,
     * so a large body (the export) can be streamed.
     */
    suspend fun <T> stream(method: String, url: HttpUrl, body: RequestBody?, consume: (Response) -> T): T =
        exchange(method, url, body, mapped = true, consume)

    /** Fetches a fresh CSRF token (and with it, if needed, a fresh anonymous session). */
    suspend fun refreshCsrf(): String {
        val r = withContext(Dispatchers.IO) {
            execute(Request.Builder().url(url("api/csrf")).get().header("Accept", "application/json").build())
                .use { it.readJson() }
        }
        val t = r.str("token")
        if (r.status !in 200..299 || t == null) {
            throw ApiException(r.status, null, if (r.status == 404) OLD_SERVER else "This does not look like a Schautrack server.")
        }
        csrf = t
        return t
    }

    private suspend fun <T> exchange(
        method: String,
        url: HttpUrl,
        body: RequestBody?,
        mapped: Boolean,
        consume: (Response) -> T,
    ): T {
        val write = method != "GET" && method != "HEAD"
        var token = if (write) csrf ?: refreshCsrf() else null
        var csrfRetried = false
        while (true) {
            val request = Request.Builder().url(url).method(method, body)
                .header("Accept", "application/json")
                .apply { token?.let { header("X-CSRF-Token", it) } }
                .build()
            val outcome: Outcome<T> = withContext(Dispatchers.IO) {
                val response = execute(request)
                val code = response.code
                val peek = if (code in 200..299 && !mapped) null else peekJson(response)
                val error = peek.str("error")
                val flag = { key: String -> (peek?.get(key) as? JsonPrimitive)?.booleanOrNull == true }
                val decided: Outcome<T>? = when {
                    // Most handlers answer 200 {ok:false,error} for a rejected value.
                    code in 200..299 && mapped && (peek?.get("ok") as? JsonPrimitive)?.booleanOrNull == false ->
                        Outcome.Fail(ApiException(code, null, error ?: GENERIC))
                    code in 200..299 -> null
                    code == 403 && flag("requireStepUp") -> Outcome.Fail(
                        StepUpRequired(
                            methods = (peek?.get("methods") as? JsonArray)
                                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.let(StepUpMethod::of) }
                                ?.toSet().orEmpty(),
                            totpRequired = flag("totpRequired"),
                        ),
                    )
                    code == 403 && write && !csrfRetried && error?.contains("csrf", ignoreCase = true) == true ->
                        Outcome.RetryCsrf
                    !mapped -> null
                    code in 300..399 -> {
                        val to = response.header("Location")?.let { url.resolve(it) }
                        Outcome.Fail(
                            if (to == null || to.encodedPath.startsWith("/login")) SessionExpired()
                            else ApiException(code, null, GENERIC),
                        )
                    }
                    code == 401 && isStepUpPath(url) && !flag("lockout") ->
                        Outcome.Fail(ApiException(401, null, error ?: "That didn't match. Please try again."))
                    code == 401 -> Outcome.Fail(error?.let { SessionExpired(it) } ?: SessionExpired())
                    else -> Outcome.Fail(ApiException(code, null, error ?: defaultMessage(code)))
                }
                if (decided != null) {
                    response.close()
                    decided
                } else {
                    Outcome.Done(response.use { consume(it) })
                }
            }
            when (outcome) {
                is Outcome.Done -> return outcome.value
                is Outcome.Fail -> throw outcome.error
                Outcome.RetryCsrf -> {
                    csrfRetried = true
                    csrf = null
                    token = refreshCsrf()
                }
            }
        }
    }

    private sealed interface Outcome<out T> {
        data class Done<T>(val value: T) : Outcome<T>
        data class Fail(val error: ApiException) : Outcome<Nothing>
        data object RetryCsrf : Outcome<Nothing>
    }

    private fun peekJson(response: Response): JsonObject? = try {
        runCatching { ApiJson.parseToJsonElement(response.peekBody(PEEK_LIMIT).string()).jsonObject }.getOrNull()
    } catch (e: IOException) {
        null
    }

    private fun execute(request: Request): Response = try {
        client.newCall(request).execute()
    } catch (e: IOException) {
        throw ApiException(0, null, "Could not reach the server: ${e.message ?: e.javaClass.simpleName}")
    }

    private fun isStepUpPath(url: HttpUrl) = url.encodedPath.startsWith("/api/auth/step-up")

    companion object {
        const val OLD_SERVER = "This server does not offer the API the app needs. Update the server, or use the web version."
        private const val GENERIC = "The request failed."
        private const val PEEK_LIMIT = 64L * 1024

        private fun defaultMessage(status: Int) = when (status) {
            403 -> "Not allowed."
            404 -> "Not found."
            429 -> "Too many requests. Please wait a moment."
            else -> "The server answered $status."
        }

        internal fun Response.readJson(): SessionResponse {
            val text = try {
                body.string()
            } catch (e: IOException) {
                throw ApiException(0, null, "Could not reach the server: ${e.message ?: e.javaClass.simpleName}")
            }
            return SessionResponse(code, runCatching { ApiJson.parseToJsonElement(text).jsonObject }.getOrNull())
        }
    }
}
