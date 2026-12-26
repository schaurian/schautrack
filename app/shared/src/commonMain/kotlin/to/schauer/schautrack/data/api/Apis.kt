package to.schauer.schautrack.data.api

import kotlinx.coroutines.flow.Flow
import to.schauer.schautrack.data.http.HttpUrl
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.data.model.AccountSettings
import to.schauer.schautrack.data.model.AdminOverview
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.AppliedBudget
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.BarcodeFood
import to.schauer.schautrack.data.model.Captcha
import to.schauer.schautrack.data.model.Days
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.EntryPatch
import to.schauer.schautrack.data.model.Estimate
import to.schauer.schautrack.data.model.ImportReport
import to.schauer.schautrack.data.model.Invite
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Links
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Note
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.Passkey
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.PlanMetrics
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.data.model.Reset2faResult
import to.schauer.schautrack.data.model.Reset2faStep
import to.schauer.schautrack.data.model.ResendResult
import to.schauer.schautrack.data.model.ResetResult
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SavedFoodPatch
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.data.model.TodoInput
import to.schauer.schautrack.data.model.TodoPatch
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.data.model.TotpSetup
import to.schauer.schautrack.data.model.Weight
import kotlinx.datetime.LocalDate
import to.schauer.schautrack.data.AuthApi as LegacyAuthApi

// The app's data contract. Every feature lane codes against these interfaces
// (fakes in test/fakes/), never against OkHttp. v1 calls (bearer token) throw
// ApiException; session calls also throw StepUpRequired (on the calls marked
// S+) and SessionExpired. Lists are complete: paginated endpoints are followed.

interface MeApi {
    suspend fun me(): Me
    suspend fun patch(p: MePatch): Me
}

interface DaysApi {
    /** One row per day in [from, to] (at most 400 days), judged against the target account's goals. */
    suspend fun days(from: LocalDate, to: LocalDate, user: Long? = null): Days
}

interface EntriesApi {
    suspend fun list(date: LocalDate, user: Long? = null): List<Entry>
    suspend fun create(body: EntryCreate, idempotencyKey: String): Entry
    suspend fun update(id: Long, patch: EntryPatch): Entry
    suspend fun delete(id: Long)
    suspend fun saveAsFood(id: Long, idempotencyKey: String): SavedFood
}

interface WeightApi {
    /** Newest first; [to] bounds it to readings on or before that day. */
    suspend fun list(user: Long? = null, limit: Int = 120, to: LocalDate? = null): List<Weight>

    /** [bodyFat] Absent leaves a stored reading alone; Value(null) clears it. */
    suspend fun put(date: LocalDate, weight: Double, bodyFat: Optional<Double> = Optional.Absent): Weight
    suspend fun delete(date: LocalDate)
}

interface FoodsApi {
    /** Own saved foods, or with [user] a linked account's (needs that account to share `savedfoods`). */
    suspend fun saved(user: Long? = null): List<SavedFood>
    suspend fun create(body: SavedFoodInput, idempotencyKey: String): SavedFood
    suspend fun update(id: Long, patch: SavedFoodPatch): SavedFood
    suspend fun delete(id: Long)
    suspend fun track(id: Long, date: LocalDate, idempotencyKey: String, quantity: Int = 1): Entry
    suspend fun barcode(code: String): BarcodeFood
    suspend fun estimate(imageDataUri: String, context: String?, idempotencyKey: String): Estimate

    /**
     * An estimate from a meal described in words ([description], 1–1000 characters
     * after trimming): the same endpoint without an `image`, answered with items.
     */
    suspend fun describe(description: String, idempotencyKey: String): Estimate
}

interface TodosApi {
    suspend fun list(): List<Todo>
    suspend fun create(body: TodoInput, idempotencyKey: String): Todo
    suspend fun update(id: Long, patch: TodoPatch): Todo
    suspend fun delete(id: Long)
    suspend fun day(date: LocalDate, user: Long? = null): List<TodoDayItem>
    suspend fun setCompletion(id: Long, date: LocalDate, done: Boolean)
}

interface NotesApi {
    suspend fun get(date: LocalDate, user: Long? = null): Note

    /** An empty [content] deletes the note. */
    suspend fun put(date: LocalDate, content: String): Note
}

interface PlanApi {
    suspend fun plan(): Plan
    suspend fun putMetrics(m: PlanMetrics): Plan
    suspend fun clearMetrics()
    suspend fun putGoal(g: PlanGoalInput): Plan
    suspend fun abandonGoal()

    /** Writes the plan's budget as the calorie goal; refetch `me` afterwards. 409 `no-budget` when there is none. */
    suspend fun applyBudget(idempotencyKey: String): AppliedBudget
}

interface LinksApi {
    /** Accepted links + pending requests + max_links + available_slots. */
    suspend fun links(): Links
    suspend fun request(email: String, idempotencyKey: String): LinkRequest
    suspend fun accept(requestId: Long, idempotencyKey: String): Link

    /** Declines an incoming request or cancels an outgoing one. */
    suspend fun dismiss(requestId: Long)
    suspend fun update(userId: Long, patch: LinkPatch): Link
    suspend fun remove(userId: Long)
}

interface EventsApi {
    /**
     * GET /events as a cold flow: connects on collect, reconnects with backoff
     * (1, 2, 5, 10 s, then 30 s) and never completes on its own; `ping` is
     * filtered out. Collect it only while the app is in the foreground.
     */
    fun events(): Flow<ServerEvent>
}

/** The session-surface sign-in flows. Extends the legacy interface the current login screen uses. */
interface AuthApi : LegacyAuthApi {
    suspend fun authInfo(): AuthInfo
    suspend fun registrationInfo(): RegistrationInfo
    suspend fun captcha(): Captcha
    suspend fun register(step: RegisterStep): RegisterResult
    suspend fun resendVerification(captcha: String?): ResendResult
    suspend fun forgotPassword(email: String, captcha: String?)
    suspend fun resetPassword(code: String, password: String?, confirm: String?): ResetResult
    suspend fun reset2fa(step: Reset2faStep): Reset2faResult

    /**
     * The WebAuthn request options JSON for Credential Manager (`publicKey`
     * unwrapped). [expectEmail] binds the login to that account (re-auth): the
     * server then refuses another account's passkey with
     * `passkey_account_mismatch`.
     */
    suspend fun passkeyLoginBegin(expectEmail: String? = null): String
    suspend fun passkeyLoginFinish(responseJson: String): LoginStep

    /**
     * The Custom Tab URL for the B4 handoff; [challenge] and [state] come from
     * a [to.schauer.schautrack.data.auth.Pkce]. [expectEmail] (login only)
     * binds the login to that account: the server answers
     * `oidc_account_mismatch` for any other.
     */
    fun oidcStartUrl(challenge: String, state: String, purpose: OidcPurpose, redirectUri: String, expectEmail: String? = null): HttpUrl

    /** Redeems the handoff code with the attempt's [state]. Login → [LoginStep.SignedIn]; step-up/link → SignedIn means done. */
    suspend fun oidcExchange(code: String, verifier: String, state: String): LoginStep
    suspend fun revokeToken(id: Long)
}

interface StepUpApi {
    /** Throws ApiException(401) on a wrong password or code, SessionExpired on lockout. */
    suspend fun password(password: String, totp: String?)
    suspend fun passkeyBegin(): String
    suspend fun passkeyFinish(responseJson: String)
    // OIDC step-up = AuthApi.oidcStartUrl(purpose = StepUp) + oidcExchange
}

/** The account's credentials and data. S+ calls may throw StepUpRequired. */
interface AccountApi {
    /** GET /api/settings merged with GET /api/me (isAdmin). */
    suspend fun settings(): AccountSettings
    suspend fun requestEmailChange(email: String) // S+
    suspend fun verifyEmailChange(code: String)
    suspend fun cancelEmailChange()
    suspend fun changePassword(new: String, confirm: String) // S+
    suspend fun totpSetup(): TotpSetup
    suspend fun totpCancel()
    suspend fun totpEnable(code: String): List<String> // S+, backup codes
    suspend fun totpDisable() // S+
    suspend fun backupCodes(): List<String> // S+
    suspend fun passkeys(): List<Passkey>
    suspend fun passkeyRegisterBegin(): String // S+, creation options JSON
    suspend fun passkeyRegisterFinish(name: String, responseJson: String)
    suspend fun passkeyRename(id: Long, name: String)
    suspend fun passkeyDelete(id: Long) // S+
    /** The web's link start, `POST /auth/oidc/link`: its answer is unused, its step-up gate is the point. */
    suspend fun oidcLinkBegin() // S+
    suspend fun oidcUnlink(accountId: Long) // S+
    suspend fun tokens(): TokenList
    suspend fun createToken(name: String, scopes: List<String>, expiresInDays: Int?): MintedToken // S+
    suspend fun deleteToken(id: Long)
    suspend fun export(sink: ExportSink) // S+, the JSON in chunks
    suspend fun import(file: ByteArray, dryRun: Boolean): ImportReport // S+
    suspend fun deleteAccount() // S+
    suspend fun aiSettings(body: AiSettingsInput)
    suspend fun logout()
}

interface AdminApi {
    /** [page] is 0-based, [PAGE_SIZE] users per page. */
    suspend fun overview(sort: AdminSort, page: Int): AdminOverview
    suspend fun deleteUser(id: Long)

    /** A null value unsets the key (sent as ""), as the web's "(unset)" does. */
    suspend fun saveSettings(values: Map<String, String?>)
    suspend fun invites(): List<Invite>
    suspend fun createInvite(email: String?): Invite
    suspend fun deleteInvite(id: Long)

    companion object {
        const val PAGE_SIZE = 25
    }
}

class Apis(
    val me: MeApi,
    val days: DaysApi,
    val entries: EntriesApi,
    val weight: WeightApi,
    val foods: FoodsApi,
    val todos: TodosApi,
    val notes: NotesApi,
    val plan: PlanApi,
    val links: LinksApi,
    val events: EventsApi,
    val auth: AuthApi,
    val stepUp: StepUpApi,
    val account: AccountApi,
    val admin: AdminApi,
)

/** Where an export's bytes go (a temp file the platform's save dialog then takes). */
fun interface ExportSink {
    suspend fun write(chunk: ByteArray)
}
