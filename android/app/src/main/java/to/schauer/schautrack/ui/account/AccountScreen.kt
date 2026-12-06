package to.schauer.schautrack.ui.account

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.OidcRedirectBus

/**
 * The Account tab (L7): Profile, Security, Developer, Your data, Support,
 * Administration (admins: `nav.push(Route.Admin())`), Danger zone, Log out.
 * [onSignOut] revokes this device's token and clears it; [onStepUp] shows the
 * step-up sheet and retries on success; [openInBrowser] opens a Custom Tab.
 *
 * A3 stub: owned by L7 from here on. The stub keeps a working Log out so the
 * integration build stays usable.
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
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).testTag("account-screen")) {
        PageHeader(stringResource(R.string.common__nav_account), description = stringResource(R.string.settings__accountsections_description))
        PageSkeleton(PageSkeletonVariant.List)
        StButton(
            stringResource(R.string.settings__account_logout), onSignOut,
            Modifier.fillMaxWidth().padding(16.dp).testTag("sign-out"),
            variant = StButtonVariant.Outline, loading = signingOut, icon = LucideIcons.LogOut,
        )
    }
}
