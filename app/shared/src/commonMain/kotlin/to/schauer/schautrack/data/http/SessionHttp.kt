package to.schauer.schautrack.data.http

import io.ktor.http.fromCookieToGmtDate
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.Volatile
import kotlin.time.Clock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import to.schauer.schautrack.data.http.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.NetworkMessage
import to.schauer.schautrack.data.NoServer
import to.schauer.schautrack.data.ApiJson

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
 * This jar is the only cookie store: the transports keep none of their own.
 */
class SessionCookieJar(
    baseUrl: String,
    initial: String?,
    private val onSessionCookie: (String?) -> Unit = {},
) {
    // Copy-on-write: concurrent calls swap whole maps, so no lock is needed in common code.
    private val cookies = AtomicReference<Map<String, String>>(
        if (initial != null && '=' in initial) initial.split("=", limit = 2).let { mapOf(it[0] to it[1]) } else emptyMap(),
    )

    /** Applies a response's `Set-Cookie` headers. */
    fun saveFromResponse(setCookies: List<String>) {
        if (setCookies.isEmpty()) return
        val parsed = setCookies.flatMap(::splitSetCookies).mapNotNull(::parseSetCookie)
        if (parsed.isEmpty()) return
        while (true) {
            val before = cookies.load()
            val after = before.toMutableMap()
            for (c in parsed) if (isExpired(c)) after.remove(c.name) else after[c.name] = c.value
            if (cookies.compareAndSet(before, after)) {
                if (before[SESSION_COOKIE] != after[SESSION_COOKIE]) onSessionCookie(after[SESSION_COOKIE]?.let { "$SESSION_COOKIE=$it" })
                return
            }
        }
    }

    /** The `Cookie` request header, or null when the jar is empty. */
    fun cookieHeader(): String? =
        cookies.load().entries.takeIf { it.isNotEmpty() }?.joinToString("; ") { "${it.key}=${it.value}" }

    /** The current session cookie as `name=value`. */
    fun sessionCookie(): String? = cookies.load()[SESSION_COOKIE]?.let { "$SESSION_COOKIE=$it" }

    fun clear() = cookies.store(emptyMap())

    companion object {
        const val SESSION_COOKIE = "schautrack.sid"

        /** One `Set-Cookie` header: name and value kept exactly as sent (never decoded), plus its lifetime. */
        class SetCookie(val name: String, val value: String, val maxAge: Long?, val expiresAtMillis: Long?)

        fun parseSetCookie(header: String): SetCookie? {
            val parts = header.split(';')
            val nv = parts.first()
            val eq = nv.indexOf('=')
            if (eq <= 0) return null
            var maxAge: Long? = null
            var expires: Long? = null
            for (attr in parts.drop(1)) {
                val k = attr.substringBefore('=').trim().lowercase()
                val v = attr.substringAfter('=', "").trim()
                when (k) {
                    "max-age" -> maxAge = v.toLongOrNull()
                    "expires" -> expires = runCatching { v.fromCookieToGmtDate().timestamp }.getOrNull()
                }
            }
            return SetCookie(nv.substring(0, eq).trim(), nv.substring(eq + 1).trim(), maxAge, expires)
        }

        fun isExpired(c: SetCookie): Boolean {
            c.maxAge?.let { return it <= 0 }
            val exp = c.expiresAtMillis ?: return false
            return exp < Clock.System.now().toEpochMilliseconds()
        }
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
    private val transport: HttpTransport,
    val cookies: SessionCookieJar,
) {
    /** Null when [baseUrl] is no http(s) URL: calls then fail, construction never does. */
    private val base: HttpUrl? = serverBase(baseUrl)

    @Volatile
    private var csrf: String? = null

    fun url(path: String, build: HttpUrl.Builder.() -> Unit = {}): HttpUrl =
        (base ?: throw NoServer.exception()).newBuilder().addPathSegments(path.trimStart('/')).apply(build).build()

    /** GET, mapped: returns the JSON object of a 2xx. */
    suspend fun getJson(path: String, build: HttpUrl.Builder.() -> Unit = {}): JsonObject =
        call("GET", url(path, build), null).json ?: JsonObject(emptyMap())

    /** POST a JSON body, mapped. */
    suspend fun postJson(path: String, json: String? = null, build: HttpUrl.Builder.() -> Unit = {}): JsonObject =
        call("POST", url(path, build), (json ?: "{}").toRequestBody(JSON_MEDIA)).json ?: JsonObject(emptyMap())

    /** POST without the 401/`ok:false` mapping, for pre-auth flows (login, register, …). CSRF and step-up still apply. */
    suspend fun postRaw(path: String, json: String?, build: HttpUrl.Builder.() -> Unit = {}): SessionResponse =
        exchange("POST", url(path, build), (json ?: "{}").toRequestBody(JSON_MEDIA), mapped = false) { it.readJson() }

    /** GET without the mapping. */
    suspend fun getRaw(path: String): SessionResponse =
        exchange("GET", url(path), null, mapped = false) { it.readJson() }

    /** A mapped call with any body. */
    suspend fun call(method: String, url: HttpUrl, body: RequestBody?, readTimeoutMs: Long? = null): SessionResponse =
        exchange(method, url, body, mapped = true, readTimeoutMs) { it.readJson() }

    /**
     * A mapped call whose successful response is handed to [consume] unread,
     * so a large body (the export) can be streamed.
     */
    suspend fun <T> stream(method: String, url: HttpUrl, body: RequestBody?, readTimeoutMs: Long? = null, consume: (HttpReply) -> T): T =
        exchange(method, url, body, mapped = true, readTimeoutMs, consume)

    /** Fetches a fresh CSRF token (and with it, if needed, a fresh anonymous session). */
    suspend fun refreshCsrf(): String {
        val r = execute(HttpCall("GET", url("api/csrf"), listOf("Accept" to "application/json"))).readJson()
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
        readTimeoutMs: Long? = null,
        consume: (HttpReply) -> T,
    ): T {
        val write = method != "GET" && method != "HEAD"
        var token = if (write) csrf ?: refreshCsrf() else null
        var csrfRetried = false
        while (true) {
            val headers = buildList {
                add("Accept" to "application/json")
                token?.let { add("X-CSRF-Token" to it) }
            }
            val outcome: Outcome<T> = run {
                val response = execute(HttpCall(method, url, headers, body, readTimeoutMs))
                val code = response.code
                val peek = if (code in 200..299 && !mapped) null else peekJson(response)
                val error = peek.str("error")
                val flag = { key: String -> (peek?.get(key) as? JsonPrimitive)?.booleanOrNull == true }
                val decided: Outcome<T>? = when {
                    // A session call answered with HTML is the SPA (a redirect to the login page
                    // that the platform followed on its own): the session is gone.
                    code in 200..299 && mapped && isHtml(response) && url.encodedPath.startsWith("/api/") ->
                        Outcome.Fail(SessionExpired())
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
                    // A step-up 401 is a wrong password, unless the session itself is gone
                    // (RequireLogin's and the step-up handler's own "no session" answers).
                    code == 401 && isStepUpPath(url) && !flag("lockout") && error !in NO_SESSION ->
                        Outcome.Fail(ApiException(401, null, error ?: "That didn't match. Please try again."))
                    code == 401 -> Outcome.Fail(error?.let { SessionExpired(it) } ?: SessionExpired())
                    else -> Outcome.Fail(ApiException(code, null, error ?: defaultMessage(code)))
                }
                decided ?: Outcome.Done(consume(response))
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

    private fun peekJson(response: HttpReply): JsonObject? =
        runCatching { ApiJson.parseToJsonElement(response.body.copyOf(minOf(response.body.size, PEEK_LIMIT)).decodeToString()).jsonObject }.getOrNull()

    private fun isHtml(response: HttpReply): Boolean =
        response.header("Content-Type")?.lowercase()?.startsWith("text/html") == true

    private suspend fun execute(call: HttpCall): HttpReply {
        val withCookie = cookies.cookieHeader()?.let { HttpCall(call.method, call.url, call.headers + ("Cookie" to it), call.body, call.readTimeoutMs) } ?: call
        val reply = try {
            transport.execute(withCookie)
        } catch (e: TransportFailure) {
            throw NetworkMessage.exception()
        }
        cookies.saveFromResponse(reply.headers("Set-Cookie"))
        return reply
    }

    private fun isStepUpPath(url: HttpUrl) = url.encodedPath.startsWith("/api/auth/step-up")

    companion object {
        /** The server's 401 texts for "no signed-in session" (middleware.RequireLogin, handler.stepup). */
        val NO_SESSION = setOf("Authentication required", "Not authenticated")

        const val OLD_SERVER = "This server does not offer the API the app needs. Update the server, or use the web version."
        private const val GENERIC = "The request failed."
        private const val PEEK_LIMIT = 64 * 1024

        private fun defaultMessage(status: Int) = when (status) {
            403 -> "Not allowed."
            404 -> "Not found."
            429 -> "Too many requests. Please wait a moment."
            else -> "The server answered $status."
        }

        fun HttpReply.readJson(): SessionResponse =
            SessionResponse(code, runCatching { ApiJson.parseToJsonElement(string()).jsonObject }.getOrNull())
    }
}

/**
 * One `Set-Cookie` value per cookie. Foundation (the iOS transport) folds repeated
 * `Set-Cookie` headers into one comma-joined value, and only the first cookie was read,
 * so a proxy's affinity cookie in front hid `schautrack.sid`. A comma starts a new cookie
 * only where `name=` follows, never inside `Expires=Wed, 21 Oct …`.
 */
fun splitSetCookies(header: String): List<String> =
    header.split(SET_COOKIE_BOUNDARY).map { it.trim() }.filter { it.isNotEmpty() }

private val SET_COOKIE_BOUNDARY = Regex(",(?=\\s*[^;,=\\s]+=)")
