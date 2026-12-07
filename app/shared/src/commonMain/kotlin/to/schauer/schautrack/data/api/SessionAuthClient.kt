package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import to.schauer.schautrack.data.http.HttpUrl
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.data.TOKEN_EXPIRY_DAYS
import to.schauer.schautrack.data.scopesToRequest
import to.schauer.schautrack.data.http.SessionHttp
import to.schauer.schautrack.data.http.SessionResponse
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.Captcha
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.data.model.Reset2faResult
import to.schauer.schautrack.data.model.Reset2faStep
import to.schauer.schautrack.data.model.ResendResult
import to.schauer.schautrack.data.model.ResetResult

/**
 * The sign-in flows on the session surface. One instance holds one cookie
 * jar, so the captcha and 2FA steps see the session the first step created.
 * Pre-auth answers (wrong password, captcha required) come back as values,
 * not exceptions; transport and server failures throw [ApiException].
 */
class SessionAuthClient(private val http: SessionHttp) : AuthApi {

    override suspend fun login(email: String, password: String, captcha: String?): LoginStep {
        val body = buildJsonObject {
            put("email", JsonPrimitive(email.trim()))
            put("password", JsonPrimitive(password))
            captcha?.trim()?.takeIf { it.isNotEmpty() }?.let { put("captcha", JsonPrimitive(it)) }
        }
        return loginStep(http.postRaw("api/auth/login", body.toString()), afterTotp = false)
    }

    override suspend fun submitTotp(code: String): LoginStep {
        val body = buildJsonObject { put("token", JsonPrimitive(code.trim())) }
        return loginStep(http.postRaw("api/auth/login", body.toString()), afterTotp = true)
    }

    override suspend fun verifyEmail(code: String): LoginStep {
        val r = http.postRaw("api/auth/verify-email", buildJsonObject { put("code", JsonPrimitive(code.trim())) }.toString())
        return if (r.ok) LoginStep.SignedIn else LoginStep.NeedEmailCode(r.error ?: "Invalid or expired code.")
    }

    override suspend fun mintToken(name: String): MintedToken {
        // Ask for the catalogue first: an older server rejects unknown scopes with 400.
        val list = http.getRaw("api/tokens")
        if (list.status == 404) throw ApiException(404, null, SessionHttp.OLD_SERVER)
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
        val created = try {
            http.postJson("api/tokens", body.toString())
        } catch (e: ApiException) {
            if (e.status == 409) {
                throw ApiException(409, null, "This account has too many API tokens. Revoke unused ones under Account → API tokens, then try again.")
            }
            throw e
        }
        return mintedOf(created)
    }

    override fun sessionCookie(): String? = http.cookies.sessionCookie()

    override suspend fun authInfo(): AuthInfo = ApiJson.decodeFromJsonElement(AuthInfo.serializer(), http.getJson("api/auth/info"))

    override suspend fun registrationInfo(): RegistrationInfo =
        ApiJson.decodeFromJsonElement(RegistrationInfo.serializer(), http.getJson("api/auth/registration-info"))

    override suspend fun captcha(): Captcha = ApiJson.decodeFromJsonElement(Captcha.serializer(), http.getJson("api/auth/captcha"))

    override suspend fun register(step: RegisterStep): RegisterResult {
        val body = when (step) {
            is RegisterStep.Credentials -> buildJsonObject {
                put("step", JsonPrimitive("credentials"))
                put("email", JsonPrimitive(step.email.trim()))
                put("password", JsonPrimitive(step.password))
                put("timezone", JsonPrimitive(step.timezone))
                step.inviteCode?.trim()?.takeIf { it.isNotEmpty() }?.let { put("invite_code", JsonPrimitive(it)) }
                put("legal_accepted", JsonPrimitive(step.legalAccepted))
                put("health_consent", JsonPrimitive(step.healthConsent))
            }
            is RegisterStep.CaptchaAnswer -> buildJsonObject {
                put("step", JsonPrimitive("captcha"))
                put("captcha", JsonPrimitive(step.captcha.trim()))
            }
        }
        val r = http.postRaw("api/auth/register", body.toString())
        val question = r.str("captchaQuestion")
        return when {
            r.flag("requireInviteCode") -> RegisterResult.Failed(r.error ?: "Registration requires an invite code.", inviteRequired = true)
            r.ok && r.flag("requireCaptcha") -> RegisterResult.NeedCaptcha(question.orEmpty(), null)
            !r.ok && question != null -> RegisterResult.NeedCaptcha(question, r.error)
            !r.ok -> RegisterResult.Failed(r.error ?: "Registration failed (HTTP ${r.status}).")
            r.flag("requireVerification") -> RegisterResult.NeedVerification
            else -> RegisterResult.SignedIn
        }
    }

    override suspend fun resendVerification(captcha: String?): ResendResult {
        val body = buildJsonObject { captcha?.trim()?.takeIf { it.isNotEmpty() }?.let { put("captcha", JsonPrimitive(it)) } }
        val r = http.postRaw("api/auth/verify-email/resend", body.toString())
        val cooldown = r.int("cooldown")
        return when {
            cooldown != null -> ResendResult.Cooldown(cooldown)
            !r.ok && r.flag("requireCaptcha") -> ResendResult.NeedCaptcha(r.str("captchaQuestion").orEmpty(), r.error)
            !r.ok -> ResendResult.Failed(r.error ?: "Could not resend the code.")
            else -> ResendResult.Sent(r.flag("nextRequiresCaptcha"), r.str("captchaQuestion"))
        }
    }

    override suspend fun forgotPassword(email: String, captcha: String?) {
        val body = buildJsonObject {
            put("email", JsonPrimitive(email.trim()))
            put("captcha", JsonPrimitive(captcha?.trim().orEmpty()))
        }
        val r = http.postRaw("api/auth/forgot-password", body.toString())
        if (!r.ok) throw ApiException(r.status, null, r.error ?: "Could not send the reset email.")
    }

    override suspend fun resetPassword(code: String, password: String?, confirm: String?): ResetResult {
        val body = buildJsonObject {
            put("code", JsonPrimitive(code.trim()))
            password?.let { put("password", JsonPrimitive(it)) }
            confirm?.let { put("confirm_password", JsonPrimitive(it)) }
        }
        val r = http.postRaw("api/auth/reset-password", body.toString())
        return when {
            !r.ok -> ResetResult.Failed(r.error ?: "Invalid or expired code.")
            r.flag("codeVerified") -> ResetResult.CodeVerified
            else -> ResetResult.Done
        }
    }

    override suspend fun reset2fa(step: Reset2faStep): Reset2faResult {
        val body = when (step) {
            is Reset2faStep.Request -> buildJsonObject {
                put("step", JsonPrimitive("request"))
                put("email", JsonPrimitive(step.email.trim()))
                put("password", JsonPrimitive(step.password))
            }
            is Reset2faStep.Verify -> buildJsonObject {
                put("step", JsonPrimitive("verify"))
                put("code", JsonPrimitive(step.code.trim()))
            }
        }
        val r = http.postRaw("api/auth/reset-2fa", body.toString())
        return if (r.ok) Reset2faResult.Ok(r.str("message")) else Reset2faResult.Failed(r.error ?: "Request failed (HTTP ${r.status}).")
    }

    override suspend fun passkeyLoginBegin(expectEmail: String?): String {
        val r = http.postRaw("passkeys/login/begin", null) {
            if (!expectEmail.isNullOrBlank()) addQueryParameter("expect_email", expectEmail)
        }
        if (!r.ok || r.json == null) throw ApiException(r.status, null, r.error ?: "Passkey sign-in is not available.")
        return unwrapPublicKey(r.json)
    }

    override suspend fun passkeyLoginFinish(responseJson: String): LoginStep =
        loginStep(http.postRaw("passkeys/login/finish", responseJson), afterTotp = false)

    override fun oidcStartUrl(challenge: String, state: String, purpose: OidcPurpose, redirectUri: String, expectEmail: String?): HttpUrl =
        http.url("api/auth/oidc/login") {
            addQueryParameter("client", "android")
            addQueryParameter("code_challenge", challenge)
            addQueryParameter("redirect_uri", redirectUri)
            addQueryParameter("purpose", purpose.wire)
            addQueryParameter("state", state)
            if (!expectEmail.isNullOrBlank()) addQueryParameter("expect_email", expectEmail)
        }

    override suspend fun oidcExchange(code: String, verifier: String, state: String): LoginStep {
        val body = buildJsonObject {
            put("code", JsonPrimitive(code))
            put("code_verifier", JsonPrimitive(verifier))
            put("state", JsonPrimitive(state))
        }
        val r = http.postRaw("api/auth/oidc/exchange", body.toString())
        return if (r.ok) LoginStep.SignedIn else LoginStep.Failed(r.error ?: "invalid_code")
    }

    override suspend fun revokeToken(id: Long) {
        http.postJson("api/tokens/$id/delete")
    }

    private fun loginStep(r: SessionResponse, afterTotp: Boolean): LoginStep {
        if (r.flag("lockout")) return LoginStep.Lockout(r.error ?: "Too many failed attempts. Please sign in again.")
        if (r.flag("requireCaptcha")) {
            val err = r.error?.takeUnless { it == "Captcha required." }
            return LoginStep.NeedCaptcha(r.str("captchaQuestion").orEmpty(), err)
        }
        if (!r.ok) {
            if (afterTotp && r.status == 401) return LoginStep.NeedTotp(r.error ?: "Invalid 2FA code.")
            return LoginStep.Failed(r.error ?: "Sign-in failed (HTTP ${r.status}).")
        }
        if (r.flag("requireToken")) return LoginStep.NeedTotp(null)
        if (r.flag("requireVerification")) return LoginStep.NeedEmailCode(null)
        return LoginStep.SignedIn
    }

    companion object {
        /** go-webauthn wraps options as `{"publicKey":{…}}`; Credential Manager wants the inner object. */
        fun unwrapPublicKey(obj: JsonObject): String = ((obj["publicKey"] as? JsonObject) ?: obj).toString()

        fun mintedOf(created: JsonObject): MintedToken {
            val token = (created["token"] as? JsonPrimitive)?.contentOrNull
            val id = ((created["record"] as? JsonObject)?.get("id") as? JsonPrimitive)?.contentOrNull?.toLongOrNull()
            if (token == null || id == null) throw ApiException(200, null, "Could not create an access token.")
            return MintedToken(token, id)
        }
    }
}
