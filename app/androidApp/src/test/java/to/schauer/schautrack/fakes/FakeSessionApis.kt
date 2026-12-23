package to.schauer.schautrack.fakes

import to.schauer.schautrack.data.http.HttpUrl
import to.schauer.schautrack.data.http.HttpUrl.Companion.toHttpUrl
import to.schauer.schautrack.data.api.ExportSink
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.data.api.AccountApi
import to.schauer.schautrack.data.api.AdminApi
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.api.StepUpApi
import to.schauer.schautrack.data.model.AccountSettings
import to.schauer.schautrack.data.model.AdminOverview
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AiSettingsInput
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.Captcha
import to.schauer.schautrack.data.model.ImportReport
import to.schauer.schautrack.data.model.Invite
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.Passkey
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.data.model.Reset2faResult
import to.schauer.schautrack.data.model.Reset2faStep
import to.schauer.schautrack.data.model.ResendResult
import to.schauer.schautrack.data.model.ResetResult
import to.schauer.schautrack.data.model.SessionUser
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.data.model.TotpSetup

class FakeAuthApi(private val baseUrl: String = "https://staging.schautrack.com") : FakeBase(), AuthApi {
    /** Answers of login/submitTotp/verifyEmail/passkey/oidc in order; SignedIn once empty. */
    val steps = ArrayDeque<LoginStep>()
    var minted = MintedToken("stk_fake", 77)
    var cookie: String? = "schautrack.sid=fake"
    var authInfo = AuthInfo(passkeysEnabled = true)
    var registrationInfo = RegistrationInfo(registrationEnabled = true)
    var registerResults = ArrayDeque<RegisterResult>()
    var resendResult: ResendResult = ResendResult.Sent(false, null)
    var resetResult: ResetResult = ResetResult.Done
    var reset2faResult: Reset2faResult = Reset2faResult.Ok(null)
    var passkeyRequestJson = """{"challenge":"c"}"""

    private fun nextStep() = steps.removeFirstOrNull() ?: LoginStep.SignedIn

    override suspend fun login(email: String, password: String, captcha: String?): LoginStep {
        record("login", email, password, captcha); return nextStep()
    }
    override suspend fun submitTotp(code: String): LoginStep { record("submitTotp", code); return nextStep() }
    override suspend fun verifyEmail(code: String): LoginStep { record("verifyEmail", code); return nextStep() }
    override suspend fun mintToken(name: String): MintedToken { record("mintToken", name); return minted }
    override fun sessionCookie(): String? = cookie
    override suspend fun authInfo(): AuthInfo { record("authInfo"); return authInfo }
    override suspend fun registrationInfo(): RegistrationInfo { record("registrationInfo"); return registrationInfo }
    override suspend fun captcha(): Captcha { record("captcha"); return Captcha("one plus one?", "<svg width=\"150\" height=\"50\"/>") }
    override suspend fun register(step: RegisterStep): RegisterResult {
        record("register", step); return registerResults.removeFirstOrNull() ?: RegisterResult.NeedVerification
    }
    override suspend fun resendVerification(captcha: String?): ResendResult { record("resendVerification", captcha); return resendResult }
    override suspend fun forgotPassword(email: String, captcha: String?) { record("forgotPassword", email, captcha) }
    override suspend fun resetPassword(code: String, password: String?, confirm: String?): ResetResult {
        record("resetPassword", code, password, confirm); return resetResult
    }
    override suspend fun reset2fa(step: Reset2faStep): Reset2faResult { record("reset2fa", step); return reset2faResult }
    override suspend fun passkeyLoginBegin(expectEmail: String?): String { record("passkeyLoginBegin", expectEmail); return passkeyRequestJson }
    override suspend fun passkeyLoginFinish(responseJson: String): LoginStep {
        record("passkeyLoginFinish", responseJson); return nextStep()
    }
    override fun oidcStartUrl(challenge: String, state: String, purpose: OidcPurpose, redirectUri: String, expectEmail: String?): HttpUrl =
        "$baseUrl/api/auth/oidc/login".toHttpUrl().newBuilder()
            .addQueryParameter("client", "android")
            .addQueryParameter("code_challenge", challenge)
            .addQueryParameter("redirect_uri", redirectUri)
            .addQueryParameter("purpose", purpose.wire)
            .addQueryParameter("state", state)
            .apply { if (expectEmail != null) addQueryParameter("expect_email", expectEmail) }
            .build()
    override suspend fun oidcExchange(code: String, verifier: String, state: String): LoginStep {
        record("oidcExchange", code, verifier, state); return nextStep()
    }
    override suspend fun revokeToken(id: Long) { record("revokeToken", id) }
}

class FakeStepUpApi : FakeBase(), StepUpApi {
    override suspend fun password(password: String, totp: String?) { record("password", password, totp) }
    override suspend fun passkeyBegin(): String { record("passkeyBegin"); return """{"challenge":"s"}""" }
    override suspend fun passkeyFinish(responseJson: String) { record("passkeyFinish", responseJson) }
}

class FakeAccountApi : FakeBase(), AccountApi {
    var settings = AccountSettings(
        user = SessionUser(id = 7, email = "ana@example.org", authMethod = "password"),
        isAdmin = false,
        hasTempSecret = false,
        oidcAccounts = emptyList(),
        timezones = listOf("UTC", "Europe/Berlin"),
    )
    var totp = TotpSetup("SECRET", "otpauth://totp/Schautrack:ana?secret=SECRET", "")
    var backupCodes = listOf("aaaa-bbbb", "cccc-dddd")
    var passkeys = listOf<Passkey>()
    var tokenList = TokenList()
    var minted = MintedToken("stk_created", 88)
    var exportBytes = """{"entries":[]}""".toByteArray()
    var importReport = ImportReport(dryRun = true, message = "Nothing was written.")

    override suspend fun settings(): AccountSettings { record("settings"); return settings }
    override suspend fun requestEmailChange(email: String) { record("requestEmailChange", email) }
    override suspend fun verifyEmailChange(code: String) { record("verifyEmailChange", code) }
    override suspend fun cancelEmailChange() { record("cancelEmailChange") }
    override suspend fun changePassword(new: String, confirm: String) { record("changePassword", new, confirm) }
    override suspend fun totpSetup(): TotpSetup { record("totpSetup"); return totp }
    override suspend fun totpCancel() { record("totpCancel") }
    override suspend fun totpEnable(code: String): List<String> { record("totpEnable", code); return backupCodes }
    override suspend fun totpDisable() { record("totpDisable") }
    override suspend fun backupCodes(): List<String> { record("backupCodes"); return backupCodes }
    override suspend fun passkeys(): List<Passkey> { record("passkeys"); return passkeys }
    override suspend fun passkeyRegisterBegin(): String { record("passkeyRegisterBegin"); return """{"challenge":"r"}""" }
    override suspend fun passkeyRegisterFinish(name: String, responseJson: String) { record("passkeyRegisterFinish", name, responseJson) }
    override suspend fun passkeyRename(id: Long, name: String) { record("passkeyRename", id, name) }
    override suspend fun passkeyDelete(id: Long) { record("passkeyDelete", id) }
    override suspend fun oidcLinkBegin() { record("oidcLinkBegin") }
    override suspend fun oidcUnlink(accountId: Long) { record("oidcUnlink", accountId) }
    override suspend fun tokens(): TokenList { record("tokens"); return tokenList }
    override suspend fun createToken(name: String, scopes: List<String>, expiresInDays: Int?): MintedToken {
        record("createToken", name, scopes, expiresInDays); return minted
    }
    override suspend fun deleteToken(id: Long) { record("deleteToken", id) }
    override suspend fun export(sink: ExportSink) { record("export"); sink.write(exportBytes) }
    override suspend fun import(file: ByteArray, dryRun: Boolean): ImportReport {
        record("import", dryRun); return importReport.copy(dryRun = dryRun)
    }
    override suspend fun deleteAccount() { record("deleteAccount") }
    override suspend fun aiSettings(body: AiSettingsInput) { record("aiSettings", body) }
    override suspend fun logout() { record("logout") }
}

class FakeAdminApi : FakeBase(), AdminApi {
    var overview = AdminOverview()
    val invites = mutableListOf<Invite>()
    private var nextId = 4000L

    override suspend fun overview(sort: AdminSort, page: Int): AdminOverview { record("overview", sort, page); return overview }
    override suspend fun deleteUser(id: Long) { record("deleteUser", id) }
    override suspend fun saveSettings(values: Map<String, String?>) { record("saveSettings", values) }
    override suspend fun invites(): List<Invite> { record("invites"); return invites.toList() }
    override suspend fun createInvite(email: String?): Invite {
        record("createInvite", email); return Invite(nextId++, "code$nextId", email).also { invites += it }
    }
    override suspend fun deleteInvite(id: Long) { record("deleteInvite", id); invites.removeAll { it.id == id } }
}

/** Every fake behind one [Apis], for ViewModel and shell tests. */
class FakeApis(
    val me: FakeMeApi = FakeMeApi(),
    val days: FakeDaysApi = FakeDaysApi(),
    val entries: FakeEntriesApi = FakeEntriesApi(),
    val weight: FakeWeightApi = FakeWeightApi(),
    val foods: FakeFoodsApi = FakeFoodsApi(),
    val todos: FakeTodosApi = FakeTodosApi(),
    val notes: FakeNotesApi = FakeNotesApi(),
    val plan: FakePlanApi = FakePlanApi(),
    val links: FakeLinksApi = FakeLinksApi(),
    val events: FakeEventsApi = FakeEventsApi(),
    val auth: FakeAuthApi = FakeAuthApi(),
    val stepUp: FakeStepUpApi = FakeStepUpApi(),
    val account: FakeAccountApi = FakeAccountApi(),
    val admin: FakeAdminApi = FakeAdminApi(),
) {
    val apis = Apis(me, days, entries, weight, foods, todos, notes, plan, links, events, auth, stepUp, account, admin)
}
