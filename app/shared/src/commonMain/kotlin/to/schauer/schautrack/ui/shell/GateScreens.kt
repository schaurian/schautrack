package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.Logo
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.theme.LocalStColors

/** A centred card with the logo, a title, a body and up to three actions. */
@Composable
private fun GateCard(title: String, body: String, tag: String, actions: @Composable () -> Unit) {
    val c = LocalStColors.current
    Box(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp).testTag(tag), contentAlignment = Alignment.Center) {
        StCard(Modifier.widthIn(max = 448.dp).fillMaxWidth()) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Logo(size = 40.dp)
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, style = MaterialTheme.typography.titleMedium, color = c.foreground, textAlign = TextAlign.Center)
                    Text(body, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, textAlign = TextAlign.Center)
                }
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) { actions() }
            }
        }
    }
}

/**
 * `/me` failed at start (the server is unreachable, or broken): Try again, and Sign out, as the
 * "server too old" screen offers. Signing out lands on Login, whose server field is how the
 * server is changed; without it a server that is gone for good left the app stuck here.
 */
@Composable
fun GateFailedScreen(detail: String?, signingOut: Boolean, onRetry: () -> Unit, onSignOut: () -> Unit) {
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp).testTag("gate-failed"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        ErrorState(onRetry = onRetry, detail = detail)
        StButton(
            stringResource(Res.string.settings__account_logout), onSignOut,
            Modifier.widthIn(max = 448.dp).fillMaxWidth().testTag("gate-failed-sign-out"),
            variant = StButtonVariant.Outline, loading = signingOut,
        )
    }
}

/** Decided question 20: the server is older than the app supports. */
@Composable
fun ServerTooOldScreen(found: String, needed: String, signingOut: Boolean, onOpenInBrowser: () -> Unit, onSignOut: () -> Unit) {
    GateCard(stringResource(Res.string.server_too_old_title), stringResource(Res.string.server_too_old_body, found, needed), "server-too-old") {
        StButton(stringResource(Res.string.server_too_old_open), onOpenInBrowser, Modifier.fillMaxWidth().testTag("too-old-open"), icon = LucideIcons.ExternalLink)
        Text(stringResource(Res.string.open_in_browser), Modifier.fillMaxWidth(), style = MaterialTheme.typography.bodySmall, color = LocalStColors.current.mutedFg, textAlign = TextAlign.Center)
        StButton(
            stringResource(Res.string.settings__account_logout), onSignOut, Modifier.fillMaxWidth().testTag("too-old-sign-out"),
            variant = StButtonVariant.Outline, loading = signingOut,
        )
    }
}

/** Decided question 9: the token predates scopes this version uses. */
@Composable
fun RescopeScreen(onSignIn: () -> Unit, onLater: () -> Unit) {
    GateCard(stringResource(Res.string.rescope_title), stringResource(Res.string.rescope_body), "rescope") {
        StButton(stringResource(Res.string.common__nav_login), onSignIn, Modifier.fillMaxWidth().testTag("rescope-sign-in"))
        StButton(stringResource(Res.string.rescope_later), onLater, Modifier.fillMaxWidth().testTag("rescope-later"), variant = StButtonVariant.Ghost)
    }
}
