package to.schauer.schautrack.data

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import to.schauer.schautrack.data.http.HttpCall
import to.schauer.schautrack.data.http.HttpTransport
import to.schauer.schautrack.data.http.HttpUrl
import to.schauer.schautrack.data.http.JSON_MEDIA
import to.schauer.schautrack.data.http.RequestBody.Companion.toRequestBody
import to.schauer.schautrack.data.http.SessionCookieJar
import to.schauer.schautrack.data.http.TransportFailure
import to.schauer.schautrack.data.http.serverBase

/** Where a sign-in attempt stands after one call. */
sealed interface LoginStep {
    /** Signed in on the session surface; the next call is [AuthApi.mintToken]. */
    data object SignedIn : LoginStep

    /** Answer the plain-text [question] (digits or a word) and send the credentials again. */
    data class NeedCaptcha(val question: String, val error: String?) : LoginStep

    /** Enter a TOTP code or a backup code. */
    data class NeedTotp(val error: String?) : LoginStep

    /** An emailed verification code is required before the account can sign in. */
    data class NeedEmailCode(val error: String?) : LoginStep

    /** Too many failed 2FA attempts: start over from email + password. */
    data class Lockout(val message: String) : LoginStep

    data class Failed(val message: String) : LoginStep
}

/** A freshly minted personal access token. */
data class MintedToken(val token: String, val id: Long)

/** The session-cookie operations the app needs: sign in, mint a token, sign out. */
interface AuthApi {
    suspend fun login(email: String, password: String, captcha: String?): LoginStep
    suspend fun submitTotp(code: String): LoginStep
    suspend fun verifyEmail(code: String): LoginStep
    suspend fun mintToken(name: String): MintedToken

    /** The signed-in session cookie (`name=value`), persisted so sign-out can revoke the token. */
    fun sessionCookie(): String?
}

/**
 * Scopes the native app uses: every data scope (a `:write` implies its `:read`).
 * Intersected with what the server offers before minting. Credentials, tokens,
 * export/import, account deletion and admin stay on the session surface and
 * have no scope on purpose.
 */
val APP_SCOPES = listOf(
    "entries:write",
    "weight:write",
    "todos:write",
    "foods:write",
    "notes:write",
    "plan:write",
    "links:write",
    "settings:write",
    "ai:estimate",
)

/**
 * The scopes to request from a server that offers [offered] (null = unknown,
 * ask for all). A `:write` the server does not know yet falls back to its
 * `:read` when that is offered, so a server older than the parity contract
 * (no `links:write`) still grants `links:read` to today's Friends tab.
 */
fun scopesToRequest(offered: Set<String>?): List<String> {
    if (offered == null) return APP_SCOPES
    return APP_SCOPES.mapNotNull { s ->
        when {
            s in offered -> s
            s.endsWith(":write") && s.replace(":write", ":read") in offered -> s.replace(":write", ":read")
            else -> null
        }
    }
}

const val TOKEN_EXPIRY_DAYS = 365

/**
 * Signs in on the session surface the web app uses (`/api/auth/…`, CSRF token in
 * `X-CSRF-Token`) and mints a personal access token for `/api/v1`. One instance
 * holds one cookie jar for a whole attempt, so the captcha and 2FA steps see the
 * session the first step created.
 */
class AuthClient(baseUrl: String, private val transport: HttpTransport) : AuthApi {

    private val parsedBase: HttpUrl? = serverBase(baseUrl)
    private val base: HttpUrl get() = parsedBase ?: throw NoServer.exception()
    private val jar = SessionCookieJar(baseUrl, null)
    private var csrf: String? = null

    override suspend fun login(email: String, password: String, captcha: String?): LoginStep {
        val body = buildJsonObject {
            put("email", JsonPrimitive(email.trim()))
            put("password", JsonPrimitive(password))
            captcha?.trim()?.takeIf { it.isNotEmpty() }?.let { put("captcha", JsonPrimitive(it)) }
        }
        return loginStep(post("api/auth/login", body, freshCsrf = true), afterTotp = false)
    }

    override suspend fun submitTotp(code: String): LoginStep {
        val body = buildJsonObject { put("token", JsonPrimitive(code.trim())) }
        return loginStep(post("api/auth/login", body, freshCsrf = true), afterTotp = true)
    }

    override suspend fun verifyEmail(code: String): LoginStep {
        val r = post("api/auth/verify-email", buildJsonObject { put("code", JsonPrimitive(code.trim())) }, freshCsrf = true)
        return if (r.ok) LoginStep.SignedIn else LoginStep.NeedEmailCode(r.error ?: "Invalid or expired code.")
    }

    override suspend fun mintToken(name: String): MintedToken {
        // Ask for the catalogue first: an older server rejects unknown scopes with 400.
        val list = send(HttpCall("GET", base.resolve("api/tokens")!!))
        if (list.status == 404) throw ApiException(404, null, OLD_SERVER)
        if (list.status !in 200..299) throw ApiException(list.status, null, list.error ?: "Could not list tokens.")
        val offered = (list.json?.get("scopes") as? JsonArray)
            ?.mapNotNull { (it as? JsonObject)?.get("scope")?.let { s -> (s as? JsonPrimitive)?.contentOrNull } }
            ?.toSet()
        val scopes = scopesToRequest(offered)
        val body = buildJsonObject {
            put("name", JsonPrimitive(name.take(60)))
            put("scopes", JsonArray(scopes.map { JsonPrimitive(it) }))
            put("expires_in_days", JsonPrimitive(TOKEN_EXPIRY_DAYS))
        }
        val r = post("api/tokens", body)
        if (r.status == 409) {
            throw ApiException(409, null, "This account has too many API tokens. Revoke unused ones in the web app under Settings → API tokens, then try again.")
        }
        if (r.status == 403 && r.json?.get("requireStepUp") != null) {
            throw ApiException(403, null, "The server asked to confirm your identity again. Please sign in again.")
        }
        val token = (r.json?.get("token") as? JsonPrimitive)?.contentOrNull
        val id = ((r.json?.get("record") as? JsonObject)?.get("id") as? JsonPrimitive)?.contentOrNull?.toLongOrNull()
        if (!r.ok || token == null || id == null) {
            throw ApiException(r.status, null, r.error ?: "Could not create an access token.")
        }
        return MintedToken(token, id)
    }

    override fun sessionCookie(): String? = jar.sessionCookie()

    private fun loginStep(r: Response, afterTotp: Boolean): LoginStep {
        val json = r.json
        if (json.flag("lockout")) return LoginStep.Lockout(r.error ?: "Too many failed attempts. Please sign in again.")
        if (json.flag("requireCaptcha")) {
            val q = (json?.get("captchaQuestion") as? JsonPrimitive)?.contentOrNull.orEmpty()
            val err = r.error?.takeUnless { it == "Captcha required." }
            return LoginStep.NeedCaptcha(q, err)
        }
        if (!r.ok) {
            if (afterTotp && r.status == 401) return LoginStep.NeedTotp(r.error ?: "Invalid 2FA code.")
            return LoginStep.Failed(r.error ?: "Sign-in failed (HTTP ${r.status}).")
        }
        if (json.flag("requireToken")) return LoginStep.NeedTotp(null)
        if (json.flag("requireVerification")) return LoginStep.NeedEmailCode(null)
        return LoginStep.SignedIn
    }

    /**
     * POSTs with the session's CSRF token. The token is only valid while the
     * server-side session behind the cookie exists, and an anonymous session
     * lapses after 15 minutes without a write, so a cached token goes stale
     * while the sign-in screen sits open. [freshCsrf] re-reads it first (the
     * sign-in submits); any CSRF rejection drops the cookie and token, starts
     * a new session and retries exactly once.
     */
    private suspend fun post(path: String, body: JsonObject, freshCsrf: Boolean = false): Response {
        val first = postOnce(path, body, if (freshCsrf) fetchCsrf() else csrf ?: fetchCsrf())
        if (!first.csrfRejected) return first
        jar.clear()
        csrf = null
        return postOnce(path, body, fetchCsrf())
    }

    private suspend fun postOnce(path: String, body: JsonObject, token: String): Response {
        return send(HttpCall("POST", base.resolve(path)!!, listOf("X-CSRF-Token" to token), body.toString().toRequestBody(JSON_MEDIA)))
    }

    private suspend fun fetchCsrf(): String {
        val r = send(HttpCall("GET", base.resolve("api/csrf")!!))
        val t = (r.json?.get("token") as? JsonPrimitive)?.contentOrNull
        if (!r.ok || t == null) {
            throw ApiException(r.status, null, if (r.status == 404) OLD_SERVER else "This does not look like a Schautrack server.")
        }
        csrf = t
        return t
    }

    private class Response(val status: Int, val json: JsonObject?) {
        val ok: Boolean
            get() = status in 200..299 && (json?.get("ok") as? JsonPrimitive)?.booleanOrNull != false
        val error: String?
            get() = (json?.get("error") as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }

        /** The server's CSRF middleware answers 403 `{"error":"Invalid CSRF token"}`. */
        val csrfRejected: Boolean
            get() = status == 403 && error?.contains("csrf", ignoreCase = true) == true
    }

    private suspend fun send(call: HttpCall): Response {
        val headers = call.headers + ("Accept" to "application/json") + listOfNotNull(jar.cookieHeader()?.let { "Cookie" to it })
        val r = try {
            transport.execute(HttpCall(call.method, call.url, headers, call.body, call.readTimeoutMs))
        } catch (e: TransportFailure) {
            throw NetworkMessage.exception()
        }
        jar.saveFromResponse(r.headers("Set-Cookie"))
        return Response(r.code, runCatching { ApiJson.parseToJsonElement(r.string()).jsonObject }.getOrNull())
    }

    private fun JsonObject?.flag(key: String): Boolean =
        (this?.get(key) as? JsonPrimitive)?.booleanOrNull == true

    companion object {
        const val SESSION_COOKIE = "schautrack.sid"
        const val OLD_SERVER = "This server does not offer the API the app needs. Update the server, or use the web version."

        /**
         * Best-effort sign-out with the persisted session: revoke the app's own
         * token, then end the session. Returns true only if the token was revoked.
         */
        suspend fun revokeAndLogout(baseUrl: String, http: HttpTransport, cookie: String, tokenId: Long): Boolean {
            val (name, value) = cookie.split("=", limit = 2).let { it[0] to it.getOrElse(1) { "" } }
            val c = AuthClient(baseUrl, http)
            c.jar.saveFromResponse(listOf("$name=$value; Path=/"))
            return try {
                val revoke = c.post("api/tokens/$tokenId/delete", JsonObject(emptyMap()))
                runCatching { c.post("api/auth/logout", JsonObject(emptyMap())) }
                revoke.ok
            } catch (_: ApiException) {
                false
            }
        }
    }
}
