package to.schauer.schautrack.ui.account

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.SectionTitle
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.circle
import to.schauer.schautrack.ui.design.icon
import to.schauer.schautrack.ui.design.rect
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/** Lucide icons the Account and Admin pages use that `LucideIcons` (A1) does not have. */
object AccountIcons {
    val Mail by lazy { icon("mail", rect(2f, 4f, 20f, 16f, 2f), "m22 7-8.991 5.727a2 2 0 0 1-2.009 0L2 7") }
    val KeyRound by lazy {
        icon(
            "key-round",
            "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z",
            circle(16.5f, 7.5f, 0.5f),
        )
    }
    private const val SHIELD =
        "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"
    val Shield by lazy { icon("shield", SHIELD) }
    val ShieldCheck by lazy { icon("shield-check", SHIELD, "m9 12 2 2 4-4") }
    val Fingerprint by lazy {
        icon(
            "fingerprint", "M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4", "M14 13.12c0 2.38 0 6.38-1 8.88",
            "M17.29 21.02c.12-.6.43-2.3.5-3.02", "M2 12a10 10 0 0 1 18-6", "M2 16h.01", "M21.8 16c.2-2 .131-5.354 0-6",
            "M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2", "M8.65 22c.21-.66.45-1.32.57-2", "M9 6.8a6 6 0 0 1 9 5.2v2",
        )
    }
    val LogIn by lazy { icon("log-in", "m10 17 5-5-5-5", "M15 12H3", "M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4") }
    val Code by lazy { icon("code", "m16 18 6-6-6-6", "m8 6-6 6 6 6") }
    val Bug by lazy {
        icon(
            "bug", "m8 2 1.88 1.88", "M14.12 3.88 16 2", "M9 7.13v-1a3.003 3.003 0 1 1 6 0v1",
            "M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6", "M12 20v-9",
            "M6.53 9C4.6 8.8 3 7.1 3 5", "M6 13H2", "M3 21c0-2.1 1.7-3.9 3.8-4", "M20.97 5c0 2.1-1.6 3.8-3.5 4",
            "M22 13h-4", "M17.2 17c2.1.1 3.8 1.9 3.8 4",
        )
    }
    val FileJson by lazy {
        icon(
            "file-json", "M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z", "M14 2v4a2 2 0 0 0 2 2h4",
            "M10 12a1 1 0 0 0-1 1v1a1 1 0 0 1-1 1 1 1 0 0 1 1 1v1a1 1 0 0 0 1 1",
            "M14 18a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1 1 1 0 0 1-1-1v-1a1 1 0 0 0-1-1",
        )
    }
    val UserX by lazy { icon("user-x", "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2", circle(9f, 7f, 4f), "m17 8 5 5", "m22 8-5 5") }
    val RotateCw by lazy { icon("rotate-cw", "M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8", "M21 3v5h-5") }
    val MailCheck by lazy {
        icon("mail-check", "M22 13V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v12c0 1.1.9 2 2 2h8", "m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7", "m16 19 2 2 4-4")
    }
}

/**
 * Runs the session calls the server may gate behind step-up (S+). On
 * [StepUpRequired] it hands the request to [requestStepUp] (the shell's
 * step-up sheet) and, when that succeeds, runs the call ONE more time. A
 * second [StepUpRequired] on that retry is reported through `onError`
 * instead of asking again, so a step-up that does not stick can never turn
 * into a loop against a credential endpoint.
 *
 * `onPaused` runs when the call is handed to step-up: the shell calls nothing
 * on cancel, so callers clear their busy state there.
 */
class StepUpRunner(
    private val scope: CoroutineScope,
    private val requestStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
) {
    /** [onResumed] runs when the confirmed step-up retries [op]: the caller shows its spinner again. */
    fun run(
        op: suspend () -> Unit,
        onError: (Throwable) -> Unit,
        onPaused: () -> Unit = {},
        onResumed: () -> Unit = {},
    ) = attempt(op, onError, onPaused, onResumed, retried = false)

    private fun attempt(op: suspend () -> Unit, onError: (Throwable) -> Unit, onPaused: () -> Unit, onResumed: () -> Unit, retried: Boolean) {
        scope.launch {
            try {
                op()
            } catch (e: CancellationException) {
                throw e
            } catch (e: StepUpRequired) {
                if (retried) {
                    onError(e)
                } else {
                    onPaused()
                    requestStepUp(e) {
                        onResumed()
                        attempt(op, onError, onPaused, onResumed, retried = true)
                    }
                }
            } catch (e: Throwable) {
                onError(e)
            }
        }
    }
}

/** A titled group on the Account page (the web's SettingsSection on /account). */
@Composable
fun AccountSection(title: String, modifier: Modifier = Modifier, testTag: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().let { if (testTag != null) it.testTag(testTag) else it },
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionTitle(title)
        content()
    }
}

/** A bordered, divided group of [AccountRow]s (web RowGroup). */
@Composable
fun RowGroup(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.xl)
    Column(modifier.fillMaxWidth().clip(shape).background(c.card, shape).border(1.dp, c.border, shape), content = content)
}

/**
 * One line in an Account group (web AccountRow): icon, label (+ muted
 * description), the current state on the right, a chevron when it opens
 * something. Without [onClick] the row is static.
 */
@Composable
fun AccountRow(
    label: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    value: String? = null,
    description: String? = null,
    loading: Boolean = false,
    divider: Boolean = false,
    testTag: String? = null,
    onClick: (() -> Unit)? = null,
) {
    val c = LocalStColors.current
    if (divider) StSeparator()
    Row(
        modifier.fillMaxWidth().heightIn(min = 56.dp)
            .let { if (onClick != null) it.clickable(enabled = !loading, role = Role.Button, onClick = onClick) else it }
            .let { if (testTag != null) it.testTag(testTag) else it }
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (icon != null) Icon(icon, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(20.dp))
        val labelStyle = MaterialTheme.typography.labelLarge.copy(fontSize = MaterialTheme.typography.bodyLarge.fontSize)
        if (value != null && description == null) {
            // Label first and whole ("Change Email" never wraps); the value takes
            // what is left and ellipsizes, as on the web.
            Text(label, Modifier.testTag("account-row-label"), style = labelStyle, color = c.cardFg, maxLines = 1, softWrap = false)
            Text(
                value, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.End,
            )
        } else {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(label, Modifier.testTag("account-row-label"), style = labelStyle, color = c.cardFg)
                if (description != null) Text(description, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
            if (value != null) {
                Text(
                    value, Modifier.widthIn(max = 160.dp), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (loading) {
            CircularProgressIndicator(Modifier.size(16.dp), color = c.mutedFg, strokeWidth = 2.dp)
        } else if (onClick != null) {
            Icon(LucideIcons.ChevronRight, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
        }
    }
}
