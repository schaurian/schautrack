package to.schauer.schautrack.ui.account

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ssoOffered
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.shell.Route
import to.schauer.schautrack.ui.shell.Tab
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import kotlinx.datetime.LocalDate
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.platform.rememberFileSaver
import to.schauer.schautrack.platform.rememberFileOpener

/**
 * The Account tab (L7), laid out as the web's /account: Profile, Security,
 * Developer, Your data, Support, Administration (admins), Danger zone and a
 * full-width Log out. Each row opens a sheet. [onSignOut] revokes this
 * device's token and clears it; [onStepUp] shows the step-up sheet and runs
 * the retry on success; [openInBrowser] opens a Custom Tab.
 *
 * Support → "Report issue" lives in Settings → Help & about (L5), which builds
 * the prefilled issue URL; this row takes the user there.
 */
@Composable
fun AccountScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    serverUrl: String,
    oidc: OidcRedirectBus,
    signingOut: Boolean,
    onSignOut: () -> Unit,
    onStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    onSessionExpired: () -> Unit,
    openInBrowser: (String) -> Unit,
    onAccountDeleted: () -> Unit = onSessionExpired,
    events: Flow<ServerEvent> = emptyFlow(),
    modifier: Modifier = Modifier,
    store: SessionStore = rememberPrefsStore(),
) {
    val vm: AccountViewModel = viewModel(key = "account-${me.token.id}") {
        AccountViewModel(apis, store, me.token.id, onStepUp, onSessionExpired)
    }
    val s by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm) { vm.onShown() }
    LaunchedEffect(vm, events) { events.collect { if (it.isResync) vm.onShown() } }
    LaunchedEffect(s.deleted) { if (s.deleted) onAccountDeleted() }

    // Outcomes of row actions (export) have no sheet to show them in: toast them.
    val toasts = LocalStToastState.current
    val pageMessage = s.message.takeIf { s.sheet == null }
    val pageText = pageMessage?.let { m -> m.text ?: m.res?.let { stringResource(it) } }
    LaunchedEffect(pageMessage) {
        if (pageText != null) {
            vm.messageShown()
            toasts.show(pageText)
        }
    }

    // SSO link: the handoff comes back through MainActivity → the bus.
    val redirect by oidc.redirect.collectAsStateWithLifecycle()
    LaunchedEffect(redirect) { if (redirect != null && vm.awaitingSso) oidc.consume()?.let(vm::ssoRedirect) }
    val platform = LocalPlatform.current
    LaunchedEffect(s.openUrl) { s.openUrl?.let { platform.openAuth(it); vm.urlOpened() } }

    val saveExport = rememberFileSaver("application/json", { vm.state.value.exportReady }) { saved -> vm.exportHandled(saved) }
    LaunchedEffect(s.exportReady) {
        if (s.exportReady != null) saveExport("schautrack-export-${LocalDate.parse(me.server.today)}.json")
    }
    val pickImport = rememberFileOpener(listOf("application/json", "text/plain", "application/octet-stream")) { name, read ->
        vm.importChosen(name, read)
    }

    // The header stays put (as on Settings); only the content scrolls.
    Column(modifier.fillMaxSize().testTag("account-screen")) {
        PageHeader(stringResource(Res.string.common__nav_account), description = stringResource(Res.string.settings__accountsections_description))
        Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState())) {
            val settings = s.settings
            when {
                settings == null && s.loadError != null -> Column(Modifier.padding(16.dp)) {
                    ErrorState(onRetry = vm::load, detail = s.loadError, retrying = s.busy == AccountBusy.Load)
                }
                settings == null -> PageSkeleton(PageSkeletonVariant.List)
                else -> AccountBody(
                    vm, s, signingOut, onSignOut,
                    onReportIssue = { nav.select(Tab.Settings) },
                    onAdmin = { nav.push(Route.Admin()) },
                )
            }
        }
    }

    AccountSheets(
        vm, s, me, serverUrl, openInBrowser,
        onPickImport = { pickImport() },
    )
}

@Composable
private fun AccountBody(
    vm: AccountViewModel,
    s: AccountState,
    signingOut: Boolean,
    onSignOut: () -> Unit,
    onReportIssue: () -> Unit,
    onAdmin: () -> Unit,
) {
    val settings = s.settings ?: return
    val user = settings.user
    val c = LocalStColors.current
    val groups = accountGroups(settings)
    // An SSO-only account has no local credentials to manage here.
    val localAuth = AccountGroup.Security in groups
    val info = s.authInfo
    Column(Modifier.fillMaxWidth().padding(16.dp).padding(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(32.dp)) {
        AccountSection(stringResource(Res.string.settings__accountsections_profile), testTag = "account-profile") {
            RowGroup {
                if (localAuth) {
                    AccountRow(
                        stringResource(Res.string.settings__email_heading), icon = AccountIcons.Mail, value = user.email,
                        testTag = "account-email", onClick = { vm.open(AccountSheet.Email) },
                    )
                } else {
                    AccountRow(user.email, icon = AccountIcons.Mail)
                }
            }
        }
        if (localAuth) {
            AccountSection(stringResource(Res.string.settings__accountsections_security), testTag = "account-security") {
                RowGroup {
                    AccountRow(
                        stringResource(Res.string.settings__password_heading), icon = AccountIcons.KeyRound,
                        testTag = "account-password", onClick = { vm.open(AccountSheet.Password) },
                    )
                    AccountRow(
                        stringResource(Res.string.settings__twofa_heading), icon = AccountIcons.ShieldCheck, divider = true,
                        value = stringResource(if (user.totpEnabled) Res.string.common__ui_on else Res.string.common__ui_off),
                        testTag = "account-2fa", onClick = { vm.open(AccountSheet.TwoFactor) },
                    )
                    if (info?.passkeysEnabled == true) {
                        AccountRow(
                            stringResource(Res.string.settings__passkey_heading), icon = AccountIcons.Fingerprint, divider = true,
                            value = passkeyRowValue(user.passkeyCount),
                            testTag = "account-passkeys", onClick = { vm.open(AccountSheet.Passkeys) },
                        )
                    }
                    if (info?.oidc != null && ssoOffered()) {
                        AccountRow(
                            stringResource(Res.string.settings__oidc_heading), icon = AccountIcons.LogIn, divider = true,
                            value = stringResource(if (user.oidcLinked) Res.string.settings__link_linked else Res.string.settings__accountsections_notlinked),
                            testTag = "account-sso", onClick = { vm.open(AccountSheet.Sso) },
                        )
                    }
                }
            }
        }
        AccountSection(stringResource(Res.string.settings__accountsections_developer), testTag = "account-developer") {
            RowGroup {
                AccountRow(
                    stringResource(Res.string.settings__apitokens_heading), icon = AccountIcons.Code,
                    testTag = "account-tokens", onClick = { vm.open(AccountSheet.Tokens) },
                )
            }
        }
        AccountSection(stringResource(Res.string.settings__accountsections_data), testTag = "account-data") {
            RowGroup {
                AccountRow(
                    stringResource(Res.string.settings__data_exportbutton), icon = LucideIcons.Download,
                    description = stringResource(Res.string.settings__data_exportdescription),
                    loading = s.busy == AccountBusy.Export, testTag = "account-export", onClick = vm::export,
                )
                AccountRow(
                    stringResource(Res.string.settings__data_importlabel), icon = LucideIcons.Upload, divider = true,
                    description = stringResource(Res.string.settings__data_importdescription),
                    testTag = "account-import", onClick = { vm.open(AccountSheet.Import) },
                )
            }
        }
        AccountSection(stringResource(Res.string.settings__accountsections_support), testTag = "account-support") {
            RowGroup {
                AccountRow(
                    stringResource(Res.string.settings__reportissue_title), icon = AccountIcons.Bug,
                    testTag = "account-report", onClick = onReportIssue,
                )
            }
        }
        if (AccountGroup.Admin in groups) {
            AccountSection(stringResource(Res.string.settings__accountsections_admin), testTag = "account-admin") {
                RowGroup {
                    AccountRow(
                        stringResource(Res.string.settings__accountsections_adminlink), icon = AccountIcons.Shield,
                        testTag = "admin-row", onClick = onAdmin,
                    )
                }
            }
        }
        AccountSection(stringResource(Res.string.settings__accountsections_danger), testTag = "account-danger") {
            val shape = RoundedCornerShape(StRadius.xl)
            Column(
                Modifier.fillMaxWidth().border(1.dp, c.destructive.copy(alpha = 0.5f), shape).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(Res.string.settings__danger_description), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                StButton(
                    stringResource(Res.string.settings__danger_deleteaccount), { vm.open(AccountSheet.Delete) },
                    Modifier.fillMaxWidth().testTag("account-delete"), variant = StButtonVariant.DestructiveOutline,
                )
            }
        }
        StButton(
            stringResource(Res.string.settings__account_logout), onSignOut,
            Modifier.fillMaxWidth().testTag("sign-out"),
            variant = StButtonVariant.Outline, size = StButtonSize.Lg, loading = signingOut, icon = LucideIcons.LogOut,
        )
    }
}

/** The page's store default: the same prefs the app signs in with. */
@Composable
fun rememberPrefsStore(): SessionStore {
    val platform = LocalPlatform.current
    return remember(platform) { platform.sessionStore }
}
