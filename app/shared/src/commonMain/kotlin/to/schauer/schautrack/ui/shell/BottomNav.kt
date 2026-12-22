package to.schauer.schautrack.ui.shell

import androidx.compose.ui.text.style.TextOverflow
import org.jetbrains.compose.resources.StringResource
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize

private fun Tab.icon(): ImageVector = when (this) {
    Tab.Today -> LucideIcons.CalendarDays
    Tab.Plan -> LucideIcons.Target
    Tab.Settings -> LucideIcons.Settings
    Tab.Account -> LucideIcons.User
}

private fun Tab.label(): StringResource = when (this) {
    Tab.Today -> Res.string.common__nav_today
    Tab.Plan -> Res.string.common__nav_plan
    Tab.Settings -> Res.string.common__nav_settings
    Tab.Account -> Res.string.common__nav_account
}

/**
 * The web's phone tab bar (BottomNav.tsx): background at 95%, 1dp top border,
 * the navigation-bar inset below; 56dp items with a 20dp Lucide icon and a
 * 12sp label. The active item is foreground and semibold with a 2dp bar along
 * its top edge; the others are muted. An 8dp dot on Settings while link
 * requests wait ([pendingIncoming] > 0).
 */
@Composable
fun BottomNav(selected: Tab, pendingIncoming: Int, onSelect: (Tab) -> Unit, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    val pendingLabel = stringResource(Res.string.common__nav_pendinglinkrequests, pendingIncoming)
    Column(
        modifier.fillMaxWidth().background(c.background.copy(alpha = 0.95f))
            .windowInsetsPadding(WindowInsets.navigationBars).testTag("bottom-nav"),
    ) {
        StSeparator()
        Row(Modifier.fillMaxWidth().selectableGroup()) {
            for (t in Tab.entries) {
                val on = t == selected
                val fg = if (on) c.foreground else c.mutedFg
                Box(
                    Modifier.weight(1f).heightIn(min = StSize.navItem)
                        .selectable(on, role = Role.Tab) { onSelect(t) }
                        .testTag("tab-${t.name.lowercase()}"),
                    contentAlignment = Alignment.Center,
                ) {
                    if (on) {
                        Box(
                            Modifier.align(Alignment.TopCenter).fillMaxWidth().padding(horizontal = 24.dp).height(2.dp)
                                .background(c.foreground).testTag("tab-active-bar"),
                        )
                    }
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.padding(vertical = 8.dp),
                    ) {
                        Icon(t.icon(), contentDescription = null, tint = fg, modifier = Modifier.size(20.dp))
                        Text(
                            stringResource(t.label()),
                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 12.sp, lineHeight = 16.sp),
                            fontWeight = if (on) FontWeight.SemiBold else FontWeight.Normal,
                            color = fg,
                            // Large font on a narrow screen split "Settings" over two lines.
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (t == Tab.Settings && pendingIncoming > 0) {
                        Box(
                            Modifier.align(Alignment.TopCenter).offset(x = 10.dp, y = 8.dp).size(8.dp)
                                .background(c.foreground, CircleShape)
                                .semantics { contentDescription = pendingLabel }
                                .testTag("tab-settings-dot"),
                        )
                    }
                }
            }
        }
    }
}
