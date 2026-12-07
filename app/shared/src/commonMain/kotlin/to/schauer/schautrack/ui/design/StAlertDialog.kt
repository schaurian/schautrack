package to.schauer.schautrack.ui.design

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * The web's AlertDialog (replaces confirm()): title, body, Cancel (outline) and
 * the action; a [destructive] action is the destructive button.
 */
@Composable
fun StAlertDialog(
    title: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismissRequest: () -> Unit,
    modifier: Modifier = Modifier,
    text: String? = null,
    cancelLabel: String = stringResource(Res.string.common__ui_cancel),
    destructive: Boolean = false,
    loading: Boolean = false,
) {
    val c = LocalStColors.current
    AlertDialog(
        onDismissRequest = onDismissRequest,
        modifier = modifier.testTag("alert-dialog"),
        shape = RoundedCornerShape(StRadius.lg),
        containerColor = c.background,
        titleContentColor = c.foreground,
        textContentColor = c.mutedFg,
        tonalElevation = 0.dp,
        title = { Text(title, style = MaterialTheme.typography.titleLarge) },
        text = text?.let { { Text(it, style = MaterialTheme.typography.bodyMedium) } },
        confirmButton = {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, androidx.compose.ui.Alignment.End)) {
                StButton(cancelLabel, onDismissRequest, variant = StButtonVariant.Outline, modifier = Modifier.testTag("alert-cancel"))
                StButton(
                    confirmLabel, onConfirm, loading = loading,
                    variant = if (destructive) StButtonVariant.Destructive else StButtonVariant.Default,
                    modifier = Modifier.testTag("alert-confirm"),
                )
            }
        },
    )
}
