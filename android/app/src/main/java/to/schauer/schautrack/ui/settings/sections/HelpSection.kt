package to.schauer.schautrack.ui.settings.sections

import android.os.Build
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.BuildConfig
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.Tab
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.sharing.DeviceInfo
import to.schauer.schautrack.ui.sharing.HelpViewModel
import to.schauer.schautrack.ui.sharing.REPO_URL
import to.schauer.schautrack.ui.sharing.displayVersion
import to.schauer.schautrack.ui.sharing.reportIssueUrl
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize

/**
 * Settings → Help & about (L5): the welcome tour (replay through [tour], then
 * Today), About (the app's version, source code, the API reference, and the
 * legal pages when the instance has them), and Report an Issue with the
 * server version. Every link opens with [openInBrowser] (a Custom Tab).
 */
@Composable
fun HelpSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    tour: TourController,
    serverUrl: String,
    openInBrowser: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: HelpViewModel = viewModel(key = "help-${System.identityHashCode(apis)}") { HelpViewModel(apis.auth) }
    val s by vm.state.collectAsStateWithLifecycle()
    val c = LocalStColors.current
    val base = serverUrl.trimEnd('/')
    val device = remember { DeviceInfo(BuildConfig.VERSION_NAME, Build.VERSION.RELEASE.orEmpty(), Build.VERSION.SDK_INT, "${Build.MANUFACTURER} ${Build.MODEL}") }

    Column(modifier.fillMaxWidth().testTag("settings-help"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        StCard(title = stringResource(R.string.settings__onboarding_heading), description = stringResource(R.string.settings__onboarding_description)) {
            StButton(
                stringResource(R.string.settings__onboarding_button),
                onClick = { tour.request(); nav.select(Tab.Today) },
                variant = StButtonVariant.Outline,
                modifier = Modifier.fillMaxWidth().testTag("replay-tour"),
            )
        }

        StCard(title = stringResource(R.string.common__about_title), modifier = Modifier.testTag("help-about")) {
            Column {
                AboutLink(stringResource(R.string.common__about_source), "about-source") { openInBrowser(REPO_URL) }
                AboutLink(stringResource(R.string.settings__apitokens_speclink), "about-api-docs") { openInBrowser("$base/api/v1/docs") }
                if (s.legalEnabled) {
                    AboutLink(stringResource(R.string.common__footer_privacy), "about-privacy") { openInBrowser("$base/privacy") }
                    AboutLink(stringResource(R.string.common__footer_terms), "about-terms") { openInBrowser("$base/terms") }
                    AboutLink(stringResource(R.string.common__footer_imprint), "about-imprint") { openInBrowser("$base/imprint") }
                }
                Text(
                    stringResource(R.string.common__about_version, aboutVersion(me.server.version, BuildConfig.VERSION_NAME)),
                    Modifier.padding(top = 4.dp).testTag("about-version"),
                    style = MaterialTheme.typography.labelSmall, color = c.mutedFg,
                )
            }
        }

        StCard(title = stringResource(R.string.settings__reportissue_title), modifier = Modifier.testTag("help-report")) {
            Text(stringResource(R.string.settings__reportissue_description), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            displayVersion(me.server.version)?.let { v ->
                val prefix = stringResource(R.string.settings__reportissue_yourversion)
                Text(
                    buildAnnotatedString {
                        withStyle(SpanStyle(color = c.mutedFg)) { append(prefix) }
                        withStyle(SpanStyle(color = c.foreground, fontWeight = FontWeight.Medium)) { append(v) }
                    },
                    Modifier.testTag("report-version"),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            StButton(
                stringResource(R.string.settings__reportissue_submit),
                onClick = { openInBrowser(reportIssueUrl(me, device)) },
                modifier = Modifier.fillMaxWidth().testTag("report-issue"),
                icon = LucideIcons.ExternalLink,
            )
        }
    }
}

/** The web's AboutLinks item: muted text, a 44dp row. */
@Composable
private fun AboutLink(text: String, tag: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = StSize.control).clickable(role = Role.Button, onClick = onClick).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, style = MaterialTheme.typography.bodyMedium, color = LocalStColors.current.mutedFg)
    }
}

/** The web's "Version v2.9.2" (the server's), followed by this app's build. */
internal fun aboutVersion(server: String, app: String): String =
    listOfNotNull(displayVersion(server), "Android $app").joinToString(" · ")
