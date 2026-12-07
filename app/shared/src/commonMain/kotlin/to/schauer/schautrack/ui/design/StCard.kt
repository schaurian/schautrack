package to.schauer.schautrack.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * The web's Card: xl radius, 1dp `border`, `card` fill, padding 16 (p-4 on
 * mobile), 16dp between children. [title]/[description]/[action] are the
 * CardHeader; pass null for a bare card.
 */
@Composable
fun StCard(
    modifier: Modifier = Modifier,
    title: String? = null,
    description: String? = null,
    action: (@Composable () -> Unit)? = null,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.xl)
    CompositionLocalProvider(LocalContentColor provides c.cardFg) {
        Column(
            modifier.fillMaxWidth().clip(shape).background(c.card, shape).border(1.dp, c.border, shape).padding(contentPadding),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (title != null || action != null) {
                // A title-only header centres its action on the title line (a 44dp button would sit below it).
                Row(verticalAlignment = if (description == null) Alignment.CenterVertically else Alignment.Top) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (title != null) Text(title, style = MaterialTheme.typography.titleMedium, color = c.cardFg)
                        if (description != null) Text(description, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                    }
                    action?.invoke()
                }
            }
            content()
        }
    }
}

enum class StAlertVariant { Default, Destructive }

/**
 * The web's Alert: lg radius, 1dp border, card fill, 16/12 padding, text-sm.
 * Destructive: red text in light; in dark the text stays foreground and the
 * border turns destructive.
 */
@Composable
fun StAlert(
    title: String?,
    modifier: Modifier = Modifier,
    description: String? = null,
    variant: StAlertVariant = StAlertVariant.Default,
    icon: ImageVector? = if (variant == StAlertVariant.Destructive) LucideIcons.CircleAlert else null,
) {
    val c = LocalStColors.current
    val destructive = variant == StAlertVariant.Destructive
    val fg = if (destructive) c.destructiveText else c.cardFg
    val border = if (destructive && c.isDark) c.destructive else c.border
    val shape = RoundedCornerShape(StRadius.lg)
    Row(
        modifier.fillMaxWidth().background(c.card, shape).border(1.dp, border, shape)
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .semantics { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (icon != null) Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.padding(top = 2.dp).size(16.dp))
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            if (title != null) Text(title, style = MaterialTheme.typography.labelLarge, color = fg)
            if (description != null) {
                Text(description, style = MaterialTheme.typography.bodyMedium, color = if (destructive) fg.copy(alpha = 0.9f) else c.mutedFg)
            }
        }
    }
}
