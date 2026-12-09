package to.schauer.schautrack.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize
import to.schauer.schautrack.ui.theme.controlBorder

/**
 * The web's Tabs list: a muted lg-radius track with 3dp padding; the active tab
 * is a background-filled md-radius pill (input/30 with an input border in dark).
 * 44dp tall on mobile. [tabs] are (value, label).
 */
@Composable
fun <T> StTabs(
    selected: T,
    tabs: List<Pair<T, String>>,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    fill: Boolean = true,
    testTagPrefix: String? = null,
) {
    val c = LocalStColors.current
    Row(
        modifier.height(StSize.control).clip(RoundedCornerShape(StRadius.lg)).background(c.muted).padding(3.dp).selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(0.dp),
    ) {
        for ((value, label) in tabs) {
            val on = value == selected
            val shape = RoundedCornerShape(StRadius.md)
            Box(
                Modifier.let { if (fill) it.weight(1f) else it }.fillMaxHeight().clip(shape)
                    .background(if (!on) Color.Transparent else if (c.isDark) c.input.copy(alpha = 0.3f) else c.background, shape)
                    .border(1.dp, if (on && c.isDark) c.input else Color.Transparent, shape)
                    .selectable(on, role = Role.Tab) { onSelect(value) }
                    .let { m -> if (testTagPrefix != null) m.testTag("$testTagPrefix-$value") else m }
                    .padding(horizontal = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    label, style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    color = if (on) c.foreground else c.mutedFg,
                )
            }
        }
    }
}

/** (fill, text) of a toggle-group item: the selected one is a solid primary fill. */
fun stToggleColors(selected: Boolean, c: StColors): Pair<Color, Color> =
    if (selected) c.primary to c.primaryFg else Color.Transparent to c.foreground

/**
 * The web's outline ToggleGroup (spacing 0) with a solid selected item: one
 * row of joined segments, md outer radius, 1dp `input` border, 44dp tall.
 * Single choice (Light | Dark | System, Limit | Target, 7 | 14 | 30 …).
 */
@Composable
fun <T> StToggleGroup(
    selected: T?,
    items: List<Pair<T, String>>,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    fill: Boolean = false,
    enabled: Boolean = true,
    testTagPrefix: String? = null,
    /** A leading 16dp icon per item, as the web's theme picker (sun / moon / monitor). */
    icons: Map<T, ImageVector> = emptyMap(),
) {
    val c = LocalStColors.current
    val outer = RoundedCornerShape(StRadius.md)
    Row(
        modifier.heightIn(min = StSize.control).clip(outer).border(1.dp, c.controlBorder, outer).selectableGroup(),
    ) {
        items.forEachIndexed { i, (value, label) ->
            val on = value == selected
            // A disabled group shows no selected segment, as the web's (review round 1).
            val (bg, fg) = stToggleColors(on && enabled, c)
            if (i > 0) StSeparator(Modifier.height(StSize.control), vertical = true)
            Box(
                Modifier.let { if (fill) it.weight(1f) else it }.height(StSize.control).background(bg)
                    .selectable(on, enabled = enabled, role = Role.RadioButton) { onSelect(value) }
                    .let { m -> if (testTagPrefix != null) m.testTag("$testTagPrefix-$value") else m }
                    .padding(horizontal = 12.dp),
                contentAlignment = Alignment.Center,
            ) {
                val tint = if (enabled) fg else fg.copy(alpha = 0.5f)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    icons[value]?.let { Icon(it, contentDescription = null, Modifier.size(16.dp), tint = tint) }
                    Text(label, style = MaterialTheme.typography.labelLarge, maxLines = 1, color = tint)
                }
            }
        }
    }
}
