package to.schauer.schautrack.ui.account

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.OidcRedirectBus

/**
 * Confirm it's you (L7) for a call that threw [required]: password (+TOTP),
 * passkey on API 34+, or SSO via the OIDC handoff. [onDone] gets true after a
 * successful step-up (the caller retries once) and false on cancel. The shell
 * shows it for a `StepUpOverlay`.
 *
 * A3 stub: owned by L7 from here on. The stub can only cancel.
 */
@Composable
fun StepUpSheet(
    apis: Apis,
    me: Me,
    nav: NavState,
    required: StepUpRequired,
    oidc: OidcRedirectBus,
    onDone: (Boolean) -> Unit,
) {
    StSheet(
        onDismissRequest = { onDone(false) },
        title = stringResource(R.string.common__stepup_title),
        description = stringResource(R.string.common__stepup_description),
        testTag = "step-up-sheet",
    ) {
        PageSkeleton(PageSkeletonVariant.Form)
    }
}
