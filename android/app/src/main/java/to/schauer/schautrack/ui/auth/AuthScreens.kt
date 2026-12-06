package to.schauer.schautrack.ui.auth

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import to.schauer.schautrack.R
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.shell.AuthScreen
import to.schauer.schautrack.ui.shell.OidcRedirectBus

/**
 * The pre-auth screens next to Login (L6): Register (prefilled from an
 * `/register?invite=` link, [invite]), verify email, forgot / reset password,
 * lost 2FA. They run before there is a token, so they take the server URL,
 * not `Apis` (build the client with `data.api.createAuthApi(serverUrl, …)`).
 * [onSignedIn] hands over a saved [Session]; [onBack] returns to Login.
 *
 * A3 stub: owned by L6 from here on.
 */
@Composable
fun AuthScreens(
    screen: AuthScreen,
    serverUrl: String,
    invite: String?,
    oidc: OidcRedirectBus,
    onNavigate: (AuthScreen?) -> Unit,
    onBack: () -> Unit,
    onSignedIn: (Session) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().testTag("auth-${screen.name.lowercase()}")) {
        PageHeader(stringResource(if (screen == AuthScreen.Register) R.string.common__nav_register else R.string.common__nav_login))
        PageSkeleton(PageSkeletonVariant.Form)
    }
}
