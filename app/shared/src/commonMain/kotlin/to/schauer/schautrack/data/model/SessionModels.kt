package to.schauer.schautrack.data.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNames

// The session surface (cookie + CSRF): the JSON the Go handlers write, which
// is camelCase in most places. Only what the app reads is modelled; unknown
// keys are ignored.

// ---- pre-auth ----

@Serializable
data class OidcProvider(val label: String = "", val slug: String = "", val logo: String = "")

/** GET /api/auth/info. [oidc] is null when SSO is not configured. */
@Serializable
data class AuthInfo(
    val passkeysEnabled: Boolean = false,
    val oidc: OidcProvider? = null,
)

/** GET /api/auth/registration-info. */
@Serializable
data class RegistrationInfo(
    val registrationEnabled: Boolean = false,
    val inviteRequired: Boolean = false,
    val legalEnabled: Boolean = false,
)

/** GET /api/auth/captcha: the picture ([svg], drawn by CaptchaImage) and its plain-text alternative [question]. */
@Serializable
data class Captcha(val question: String = "", val svg: String = "")

sealed interface RegisterStep {
    data class Credentials(
        val email: String,
        val password: String,
        val timezone: String,
        val inviteCode: String?,
        val legalAccepted: Boolean,
        val healthConsent: Boolean,
    ) : RegisterStep

    data class CaptchaAnswer(val captcha: String) : RegisterStep
}

sealed interface RegisterResult {
    /** Answer [question], then send [RegisterStep.CaptchaAnswer]. */
    data class NeedCaptcha(val question: String, val error: String?) : RegisterResult

    /** The account exists; an emailed code verifies it (AuthApi.verifyEmail). */
    data object NeedVerification : RegisterResult

    /** Signed in on the session surface; mint a token next. */
    data object SignedIn : RegisterResult

    data class Failed(val message: String, val inviteRequired: Boolean = false) : RegisterResult
}

sealed interface ResendResult {
    /** Sent. When [nextRequiresCaptcha], the next resend needs [captchaQuestion] answered. */
    data class Sent(val nextRequiresCaptcha: Boolean, val captchaQuestion: String?) : ResendResult

    /** Too soon: wait [seconds]. */
    data class Cooldown(val seconds: Int) : ResendResult

    data class NeedCaptcha(val question: String, val error: String?) : ResendResult

    data class Failed(val message: String) : ResendResult
}

sealed interface ResetResult {
    /** The code is valid; send the new password with it. */
    data object CodeVerified : ResetResult

    /** The password was changed. */
    data object Done : ResetResult

    data class Failed(val message: String) : ResetResult
}

/** POST /api/auth/reset-2fa: `request` (email + password) emails a code, `verify` removes 2FA. */
sealed interface Reset2faStep {
    data class Request(val email: String, val password: String) : Reset2faStep
    data class Verify(val code: String) : Reset2faStep
}

sealed interface Reset2faResult {
    data class Ok(val message: String?) : Reset2faResult
    data class Failed(val message: String) : Reset2faResult
}

/** Which flow an OIDC app handoff serves (B4). */
enum class OidcPurpose(val wire: String) { Login("login"), StepUp("step-up"), Link("link") }

// ---- account (GET /api/settings merged with GET /api/me) ----

@Serializable
data class SessionUser(
    val id: Long,
    val email: String,
    val timezone: String = "UTC",
    val weightUnit: String = "kg",
    val language: String? = null,
    val totpEnabled: Boolean = false,
    val preferredAiProvider: String? = null,
    val hasAiKey: Boolean = false,
    val aiKeyLast4: String = "",
    val aiModel: String? = null,
    val aiDailyLimit: Int? = null,
    val hasGlobalAiKey: Boolean = false,
    val hasGlobalAiConfig: Boolean = false,
    val passkeyCount: Int = 0,
    val oidcLinked: Boolean = false,
    /** `password|passkey|oidc|""`: how this session signed in. */
    val authMethod: String = "",
)

/**
 * service.OIDCAccount. Its keys were the Go field names (`ID`, `Provider`, …) until
 * server #900 gave it json tags (`id`, `provider`, …); both are read, so the Account
 * screen opens against either server. With only `ID` the app crashed there for every
 * account with an SSO link on a server with #900.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class OidcAccount(
    @SerialName("id") @JsonNames("ID") val id: Long,
    @SerialName("provider") @JsonNames("Provider") val provider: String = "",
    @SerialName("email") @JsonNames("Email") val email: String = "",
    @SerialName("createdAt") @JsonNames("CreatedAt") val createdAt: String = "",
)

data class AccountSettings(
    val user: SessionUser,
    val isAdmin: Boolean,
    /** A 2FA setup was started and not finished (POST /2fa/setup without enable). */
    val hasTempSecret: Boolean,
    val oidcAccounts: List<OidcAccount>,
    val timezones: List<String>,
)

@Serializable
data class TotpSetup(
    val secret: String = "",
    val otpauthUrl: String = "",
    val qrDataUrl: String = "",
)

@Serializable
data class Passkey(
    val id: Long,
    val name: String = "",
    val createdAt: String = "",
    val lastUsedAt: String? = null,
)

@Serializable
data class ApiToken(
    val id: Long,
    val name: String = "",
    val prefix: String = "",
    val scopes: List<String> = emptyList(),
    @SerialName("expires_at") val expiresAt: String? = null,
    @SerialName("last_used_at") val lastUsedAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
    val expired: Boolean = false,
)

@Serializable
data class ScopeInfo(val scope: String, val description: String = "")

/** GET /api/tokens. [scopes] is the server's grantable catalogue. */
@Serializable
data class TokenList(
    val tokens: List<ApiToken> = emptyList(),
    val scopes: List<ScopeInfo> = emptyList(),
    val max: Int = 0,
)

@Serializable
data class ImportSkippedRow(
    val kind: String = "",
    val index: Int = 0,
    val date: String? = null,
    val reason: String = "",
)

@Serializable
data class ImportSkipped(
    val total: Int = 0,
    val reported: Int = 0,
    val rows: List<ImportSkippedRow> = emptyList(),
)

/** POST /settings/import. [dryRun] true = nothing was written. */
@Serializable
data class ImportReport(
    @SerialName("dry_run") val dryRun: Boolean = false,
    val message: String = "",
    val skipped: ImportSkipped = ImportSkipped(),
)

/**
 * POST /settings/ai. The server reads strings; an absent field is not sent.
 * [clearSettings] = "true" clears every AI setting (the web's Clear).
 */
@Serializable
data class AiSettingsInput(
    @SerialName("ai_provider") val provider: Optional<String> = Optional.Absent,
    @SerialName("ai_key") val key: Optional<String> = Optional.Absent,
    @SerialName("ai_model") val model: Optional<String> = Optional.Absent,
    @SerialName("ai_daily_limit") val dailyLimit: Optional<String> = Optional.Absent,
    @SerialName("clear_settings") val clearSettings: Optional<String> = Optional.Absent,
)

// ---- admin ----

enum class AdminSort(val sort: String?, val order: String?) {
    Created(null, null),
    LastLoginDesc("last_login", "desc"),
    LastLoginAsc("last_login", "asc"),
}

@Serializable
data class AdminUser(
    val id: Long,
    val email: String,
    @SerialName("email_verified") val emailVerified: Boolean = false,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("last_login_at") val lastLoginAt: String? = null,
)

/** One admin setting: [source] is `env`, `db` or `default`; an env-sourced key is read-only. */
@Serializable
data class AdminSetting(
    val value: JsonElement? = null,
    val source: String = "",
    val section: String = "",
    val tier: String = "",
    val secret: Boolean = false,
    val dangerous: Boolean = false,
    val help: String = "",
    val isSet: Boolean = false,
    val envVar: String = "",
)

@Serializable
data class AdminOverview(
    val users: List<AdminUser> = emptyList(),
    val settings: Map<String, AdminSetting> = emptyMap(),
    /** The canonical order to render settings in. */
    val settingsOrder: List<String> = emptyList(),
)

@Serializable
data class Invite(
    val id: Long,
    val code: String,
    val email: String? = null,
    @SerialName("used_by") val usedBy: Long? = null,
    @SerialName("used_by_email") val usedByEmail: String? = null,
    @SerialName("expires_at") val expiresAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
    val unredeemable: Boolean = false,
)
