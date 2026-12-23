package to.schauer.schautrack.ui.account

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.auth.Pkce
import to.schauer.schautrack.data.http.SessionExpired
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.AccountSettings
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.ImportReport
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.Passkey
import to.schauer.schautrack.data.model.TokenList
import to.schauer.schautrack.data.model.TotpSetup
import to.schauer.schautrack.ui.shell.OidcRedirect

/** The sheets the Account page opens (one at a time, like the web's dialogs). */
enum class AccountSheet { Email, EmailVerify, Password, TwoFactor, Passkeys, Sso, Tokens, Import, Delete }

/** What is in flight, so only that button spins. */
enum class AccountBusy { Load, Email, EmailVerify, EmailCancel, Password, TotpSetup, TotpEnable, TotpDisable, Regenerate, PasskeyAdd, Sso, TokenCreate, Export, ImportDryRun, Import, Delete }

/** A message in the open sheet: the server's [text], else the web key [res]. */
data class AccountMessage(val text: String?, val res: StringResource?, val isError: Boolean)

enum class TwoFaStep { Scan, Confirm }

data class AccountState(
    val settings: AccountSettings? = null,
    val authInfo: AuthInfo? = null,
    val loadError: String? = null,
    val sheet: AccountSheet? = null,
    val busy: AccountBusy? = null,
    val message: AccountMessage? = null,
    /** 2FA setup in progress: the QR / secret (never saved anywhere). */
    val totpSetup: TotpSetup? = null,
    val twoFaStep: TwoFaStep = TwoFaStep.Scan,
    /** Backup codes shown once; [backupFromSetup] = step 3 of the wizard. */
    val backupCodes: List<String>? = null,
    val backupFromSetup: Boolean = false,
    val passkeys: List<Passkey>? = null,
    val tokens: TokenList? = null,
    /** A freshly created token's secret, shown once. Cleared when the sheet closes. */
    val freshToken: String? = null,
    /** The chosen import file's name and its dry-run report. */
    val importFile: String? = null,
    val importReport: ImportReport? = null,
    /** An export fetched and waiting for the user to pick where to save it. */
    val exportReady: ByteArray? = null,
    /** The account is gone; the screen hands over to the shell's sign-out. */
    val deleted: Boolean = false,
    /** A Custom Tab to open (the SSO link handoff), cleared by [AccountViewModel.urlOpened]. */
    val openUrl: String? = null,
    /** The token list failed to load (not a session expiry): the sheet shows an error with a retry. */
    val tokensError: String? = null,
)

/**
 * The Account tab (L7): profile, security, developer, data and danger zone.
 * Every S+ call goes through [StepUpRunner], so a step-up asks once and
 * retries once. Secrets (token, TOTP secret, backup codes) live only in this
 * in-memory state and are dropped when their sheet closes.
 */
class AccountViewModel(
    private val apis: Apis,
    private val store: SessionStore,
    /** This device's token id (`me.token.id`): never offered for revoke here. */
    val ownTokenId: Long,
    requestStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    private val onSessionExpired: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(AccountState())
    val state: StateFlow<AccountState> = _state.asStateFlow()

    private val runner = StepUpRunner(viewModelScope, requestStepUp)

    /** The verifier of an SSO link handoff in flight; used once. */
    private var linkPkce: Pkce? = null

    /** An SSO link handoff is waiting for its redirect. */
    val awaitingSso: Boolean get() = linkPkce != null

    init {
        load()
    }

    fun load() {
        _state.update { it.copy(busy = AccountBusy.Load, loadError = null) }
        viewModelScope.launch {
            try {
                val s = apis.account.settings()
                val info = runCatching { apis.auth.authInfo() }.getOrNull()
                _state.update { it.copy(settings = s, authInfo = info ?: it.authInfo, busy = null) }
            } catch (e: ApiException) {
                if (e is SessionExpired) onSessionExpired()
                _state.update { it.copy(busy = null, loadError = e.message) }
            }
        }
    }

    private var shown = false

    /**
     * Account was shown (tab switch) or the app came back (resync). The ViewModel outlives
     * the tab, so after the first show the settings are re-read quietly, as the web refetches
     * on focus: a password, 2FA or email changed elsewhere shows.
     */
    fun onShown() {
        if (shown) refreshSettings() else shown = true
    }

    private fun refreshSettings() {
        viewModelScope.launch {
            runCatching { apis.account.settings() }.onSuccess { s -> _state.update { it.copy(settings = s) } }
        }
    }

    fun open(sheet: AccountSheet) {
        _state.update { it.copy(sheet = sheet, message = null) }
        when (sheet) {
            AccountSheet.Passkeys -> loadPasskeys()
            AccountSheet.Tokens -> loadTokens()
            else -> Unit
        }
    }

    /** Closes the sheet and forgets every secret it showed. */
    fun close() {
        if (_state.value.totpSetup != null) viewModelScope.launch { runCatching { apis.account.totpCancel() } }
        _state.update {
            it.copy(
                sheet = null, message = null, busy = null,
                totpSetup = null, twoFaStep = TwoFaStep.Scan, backupCodes = null, backupFromSetup = false,
                freshToken = null, importFile = null, importReport = null,
            )
        }
    }

    // ---- shared plumbing ----

    private fun guarded(busy: AccountBusy, fallback: StringResource, op: suspend () -> Unit) {
        _state.update { it.copy(busy = busy, message = null) }
        runner.run(
            op = op,
            onError = { e -> fail(e, fallback) },
            onPaused = { _state.update { it.copy(busy = null) } },
            // The retry after step-up is busy again: without it 2FA Activate or Import could be sent twice.
            onResumed = { _state.update { it.copy(busy = busy) } },
        )
    }

    private fun fail(e: Throwable, fallback: StringResource) {
        if (e is SessionExpired) onSessionExpired()
        val text = (e as? ApiException)?.message?.takeIf { it.isNotBlank() && e !is StepUpRequired && e !is SessionExpired }
        _state.update { it.copy(busy = null, message = AccountMessage(text, if (text == null) fallback else null, isError = true)) }
    }

    private fun ok(res: StringResource?, text: String? = null) =
        _state.update { it.copy(busy = null, message = if (res == null && text == null) null else AccountMessage(text, res, false)) }

    // ---- email ----

    fun requestEmailChange(email: String) = guarded(AccountBusy.Email, Res.string.settings__email_requestfailed) {
        apis.account.requestEmailChange(email)
        _state.update { it.copy(busy = null, sheet = AccountSheet.EmailVerify) }
    }

    fun verifyEmailChange(code: String) = guarded(AccountBusy.EmailVerify, Res.string.auth__verifyemailchange_verificationfailed) {
        apis.account.verifyEmailChange(code)
        _state.update { it.copy(busy = null, sheet = null) }
        refreshSettings()
    }

    fun cancelEmailChange() {
        _state.update { it.copy(busy = AccountBusy.EmailCancel) }
        viewModelScope.launch {
            runCatching { apis.account.cancelEmailChange() }
            _state.update { it.copy(busy = null, sheet = null) }
        }
    }

    // ---- password ----

    /** Validates locally first: no point stepping up just to learn the passwords differ. */
    fun changePassword(new: String, confirm: String) {
        if (new != confirm) {
            _state.update { it.copy(message = AccountMessage(null, Res.string.settings__password_mismatch, true)) }
            return
        }
        guarded(AccountBusy.Password, Res.string.settings__password_failed) {
            apis.account.changePassword(new, confirm)
            ok(Res.string.settings__password_updated)
        }
    }

    // ---- 2FA ----

    fun totpSetup() = guarded(AccountBusy.TotpSetup, Res.string.settings__twofa_setupfailed) {
        val setup = apis.account.totpSetup()
        _state.update { it.copy(busy = null, totpSetup = setup, twoFaStep = TwoFaStep.Scan) }
    }

    fun totpStep(step: TwoFaStep) = _state.update { it.copy(twoFaStep = step, message = null) }

    fun totpCancel() {
        viewModelScope.launch { runCatching { apis.account.totpCancel() } }
        _state.update { it.copy(totpSetup = null, twoFaStep = TwoFaStep.Scan, message = null) }
    }

    fun totpEnable(code: String) = guarded(AccountBusy.TotpEnable, Res.string.settings__twofa_enablefailed) {
        val codes = apis.account.totpEnable(code)
        _state.update {
            it.copy(
                busy = null, totpSetup = null, twoFaStep = TwoFaStep.Scan,
                backupCodes = codes.takeIf { c -> c.isNotEmpty() }, backupFromSetup = true,
                message = AccountMessage(null, if (codes.isEmpty()) Res.string.settings__twofa_enabledsuccess else Res.string.settings__twofa_enabledwithcodes, false),
            )
        }
        refreshSettings()
    }

    fun totpDisable() = guarded(AccountBusy.TotpDisable, Res.string.settings__twofa_disablefailed) {
        apis.account.totpDisable()
        _state.update { it.copy(backupCodes = null) }
        ok(Res.string.settings__twofa_disabled)
        refreshSettings()
    }

    fun regenerateBackupCodes() = guarded(AccountBusy.Regenerate, Res.string.settings__twofa_regeneratefailed) {
        val codes = apis.account.backupCodes()
        _state.update {
            it.copy(busy = null, backupCodes = codes, backupFromSetup = false, message = AccountMessage(null, Res.string.settings__twofa_regenerated, false))
        }
    }

    fun backupCodesDone() = _state.update { it.copy(backupCodes = null, message = null) }

    // ---- passkeys ----

    fun loadPasskeys() {
        viewModelScope.launch {
            val list = try {
                apis.account.passkeys()
            } catch (_: ApiException) {
                _state.value.passkeys ?: emptyList()
            }
            _state.update { it.copy(passkeys = list) }
        }
    }

    /** Begin (S+) → [create] runs Credential Manager → finish. A retry after step-up runs all three again. */
    fun addPasskey(name: String, defaultName: String, create: suspend (String) -> String) =
        guarded(AccountBusy.PasskeyAdd, Res.string.settings__passkey_registerfailed) {
            val options = apis.account.passkeyRegisterBegin()
            val response = create(options)
            apis.account.passkeyRegisterFinish(name.trim().ifEmpty { defaultName }, response)
            ok(Res.string.settings__passkey_registered)
            loadPasskeys()
            refreshSettings()
        }

    fun renamePasskey(id: Long, name: String) {
        val n = name.trim()
        if (n.isEmpty()) return
        viewModelScope.launch {
            try {
                apis.account.passkeyRename(id, n)
                loadPasskeys()
            } catch (e: ApiException) {
                fail(e, Res.string.settings__passkey_renamefailed)
            }
        }
    }

    fun deletePasskey(id: Long) = guarded(AccountBusy.PasskeyAdd, Res.string.settings__passkey_removefailed) {
        apis.account.passkeyDelete(id)
        _state.update { it.copy(passkeys = it.passkeys?.filterNot { p -> p.id == id }) }
        ok(Res.string.settings__passkey_removed)
        refreshSettings()
    }

    // ---- SSO ----

    /**
     * Link SSO: first the web's own step-up-gated `POST /auth/oidc/link`, so a
     * stale session steps up before the Custom Tab opens (the handoff code it
     * brings back lives only 60 s), then the B4 handoff with `purpose=link`.
     * The tab URL lands in [AccountState.openUrl]; the screen opens it.
     */
    fun ssoLink(redirectUri: String) = guarded(AccountBusy.Sso, Res.string.settings__oidc_errors_oidc_link_failed) {
        apis.account.oidcLinkBegin()
        val url = ssoLinkUrl(redirectUri)
        _state.update { it.copy(busy = null, openUrl = url) }
    }

    /** The screen opened [AccountState.openUrl]. */
    fun urlOpened() = _state.update { it.copy(openUrl = null) }

    /** Starts the B4 handoff with `purpose=link`; returns the Custom Tab URL. */
    fun ssoLinkUrl(redirectUri: String): String {
        val p = Pkce.generate().also { linkPkce = it }
        return apis.auth.oidcStartUrl(p.challenge, p.state, OidcPurpose.Link, redirectUri).toString()
    }

    /**
     * The redirect came back: redeem it on this app's session, once. A redirect with another state (forged) is ignored.
     * The exchange runs through the step-up runner: the server asks for step-up before it spends a link code, so after
     * the sheet the same code is redeemed again (in case the step-up lapsed between [ssoLink] and the redirect).
     */
    fun ssoRedirect(r: OidcRedirect) {
        val p = linkPkce ?: return
        if (r.state != p.state) return
        linkPkce = null
        val code = r.code
        if (code == null) {
            _state.update { it.copy(message = AccountMessage(null, oidcErrorRes(r.error), true)) }
            return
        }
        guarded(AccountBusy.Sso, Res.string.settings__oidc_errors_oidc_link_failed) {
            when (val step = apis.auth.oidcExchange(code, p.verifier, p.state)) {
                LoginStep.SignedIn -> {
                    ok(Res.string.settings__oidc_success_oidc_linked)
                    refreshSettings()
                }
                is LoginStep.Failed -> fail(ApiException(400, null, step.message), Res.string.settings__oidc_errors_oidc_link_failed)
                else -> fail(ApiException(400, null, ""), Res.string.settings__oidc_errors_oidc_link_failed)
            }
        }
    }

    fun ssoUnlink() {
        val account = _state.value.settings?.oidcAccounts?.firstOrNull()
        if (account == null) {
            _state.update { it.copy(message = AccountMessage(null, Res.string.settings__oidc_accountnotfound, true)) }
            return
        }
        guarded(AccountBusy.Sso, Res.string.settings__oidc_unlinkfailed) {
            apis.account.oidcUnlink(account.id)
            ok(null)
            refreshSettings()
        }
    }

    // ---- API tokens ----

    fun loadTokens() {
        _state.update { it.copy(tokensError = null) }
        viewModelScope.launch {
            try {
                val t = apis.account.tokens()
                _state.update { it.copy(tokens = t, tokensError = null) }
            } catch (e: ApiException) {
                if (e is SessionExpired) return@launch onSessionExpired()
                // A list loaded before stays; without one the sheet shows the error, not "no tokens".
                _state.update { it.copy(tokensError = e.message?.takeIf { m -> m.isNotBlank() } ?: "") }
            }
        }
    }

    fun createToken(name: String, scopes: List<String>, expiresInDays: Int?) {
        if (name.isBlank() || scopes.isEmpty()) return
        guarded(AccountBusy.TokenCreate, Res.string.settings__apitokens_createfailed) {
            val minted = apis.account.createToken(name.trim(), scopes, expiresInDays)
            _state.update { it.copy(busy = null, freshToken = minted.token) }
            loadTokens()
        }
    }

    /** Hides the one-time secret ("Done"). */
    fun dismissFreshToken() = _state.update { it.copy(freshToken = null) }

    /** Whether [id] may be revoked here: never this device's own token. */
    fun canRevoke(id: Long): Boolean = id != ownTokenId

    fun revokeToken(id: Long) {
        if (!canRevoke(id)) return
        viewModelScope.launch {
            try {
                apis.account.deleteToken(id)
                _state.update { s -> s.copy(tokens = s.tokens?.let { t -> t.copy(tokens = t.tokens.filterNot { it.id == id }) }) }
            } catch (e: ApiException) {
                fail(e, Res.string.settings__apitokens_revokefailed)
            }
        }
    }

    // ---- export / import ----

    /**
     * Fetches the export into memory first (S+), so a cancelled step-up never
     * leaves an empty file behind; the screen then asks where to save it.
     */
    fun export() = guarded(AccountBusy.Export, Res.string.common__ui_errorstate_title) {
        var buf = ByteArray(0)
        apis.account.export { chunk -> buf += chunk }
        _state.update { it.copy(busy = null, exportReady = buf) }
    }

    /** The page toasted [AccountState.message]; drop it so a sheet opened later does not show it again. */
    fun messageShown() = _state.update { if (it.sheet == null) it.copy(message = null) else it }

    fun exportHandled(saved: Boolean) =
        _state.update { it.copy(exportReady = null, message = if (saved) AccountMessage(null, Res.string.export_saved, false) else it.message) }

    /**
     * A file was picked: run the dry run (nothing is written) and show its
     * report. [open] reopens the file each time, because a call consumes it.
     */
    fun importChosen(fileName: String, open: () -> ByteArray) {
        pendingImport = open
        _state.update { it.copy(importFile = fileName, importReport = null) }
        guarded(AccountBusy.ImportDryRun, Res.string.settings__data_importfailed) {
            val report = apis.account.import(open(), dryRun = true)
            _state.update { it.copy(busy = null, importReport = report) }
        }
    }

    private var pendingImport: (() -> ByteArray)? = null

    /** The user confirmed "Replace all" after reading the dry run: the real import. */
    fun importConfirmed() {
        val open = pendingImport ?: return
        if (_state.value.importReport?.dryRun != true) return
        guarded(AccountBusy.Import, Res.string.settings__data_importfailed) {
            val report = apis.account.import(open(), dryRun = false)
            pendingImport = null
            _state.update {
                it.copy(
                    busy = null, importReport = report, importFile = null,
                    message = AccountMessage(report.message.takeIf { m -> m.isNotBlank() }, Res.string.settings__data_importsuccess, false),
                )
            }
            refreshSettings()
        }
    }

    // ---- danger zone ----

    /**
     * Deletes the account (S+). Afterwards this device forgets the session,
     * and the shell signs out (its token is gone with the account).
     */
    fun deleteAccount() = guarded(AccountBusy.Delete, Res.string.auth__deleteaccount_couldnotdelete) {
        apis.account.deleteAccount()
        store.clear()
        // AccountScreen sees `deleted` and signs out with the web's "Account deleted"
        // note. No further API call: its 401 would race that with "session ended".
        _state.update { it.copy(busy = null, deleted = true, sheet = null) }
    }

    companion object {
        fun oidcErrorRes(code: String?): StringResource = when (code) {
            "oidc_already_linked" -> Res.string.settings__oidc_errors_oidc_already_linked
            "oidc_email_unverified" -> Res.string.settings__oidc_errors_oidc_email_unverified
            "oidc_step_up_mismatch" -> Res.string.settings__oidc_errors_oidc_step_up_mismatch
            "oidc_link_failed" -> Res.string.settings__oidc_errors_oidc_link_failed
            else -> Res.string.settings__oidc_genericerror
        }
    }
}

/** The Account page's groups, in the web's order. */
enum class AccountGroup { Profile, Security, Developer, Data, Support, Admin, Danger }

/**
 * Which groups show: Security only for accounts with local credentials (not
 * SSO-only), Administration only for admins (the server's RequireAdmin still
 * guards every admin call).
 */
fun accountGroups(settings: AccountSettings): List<AccountGroup> = AccountGroup.entries.filter {
    when (it) {
        AccountGroup.Security -> settings.user.authMethod != "oidc"
        AccountGroup.Admin -> settings.isAdmin
        else -> true
    }
}
