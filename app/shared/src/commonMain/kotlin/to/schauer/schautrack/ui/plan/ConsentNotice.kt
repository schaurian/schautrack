package to.schauer.schautrack.ui.plan

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import to.schauer.schautrack.resources.*
import to.schauer.schautrack.ui.theme.LocalStColors

/**
 * The health-data consent line under the plan details, as the web's
 * ConsentNotice: what happens to the data in plain words, and the legal basis
 * (Art. 9(2)(a) GDPR) behind "Why we ask" instead of in the sentence.
 */
@Composable
fun ConsentNotice(modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    var open by rememberSaveable { mutableStateOf(false) }
    Column(modifier.testTag("consent-notice"), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(stringResource(Res.string.dashboard__plan_metricsform_consentnotice), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
        Text(
            stringResource(Res.string.dashboard__plan_metricsform_consentwhylink),
            Modifier.heightIn(min = 44.dp).clickable(role = Role.Button) { open = !open }.testTag("consent-why"),
            style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium, color = c.foreground, textDecoration = TextDecoration.Underline,
        )
        if (open) Text(stringResource(Res.string.dashboard__plan_metricsform_consentwhy), Modifier.testTag("consent-why-text"), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
    }
}
