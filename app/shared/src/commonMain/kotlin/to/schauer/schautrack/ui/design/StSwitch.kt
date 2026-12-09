package to.schauer.schautrack.ui.design

import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.controlBorder
import to.schauer.schautrack.ui.theme.switchThumb
import to.schauer.schautrack.ui.theme.StSize

/** The web's Switch: 32×18dp track (primary when on, input when off), background thumb; 44dp touch target. */
@Composable
fun StSwitch(
    checked: Boolean,
    onCheckedChange: ((Boolean) -> Unit)?,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val c = LocalStColors.current
    val x by animateDpAsState(if (checked) 15.dp else 1.dp, label = "switch-thumb")
    val toggle = if (onCheckedChange != null) {
        Modifier.minimumInteractiveComponentSize().toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onCheckedChange)
    } else Modifier
    Box(modifier.then(toggle).let { if (testTag != null) it.testTag(testTag) else it }, contentAlignment = Alignment.Center) {
        Box(
            Modifier.alpha(if (enabled) 1f else 0.5f).size(width = 32.dp, height = 18.dp)
                .background(if (checked) c.primary else c.input, CircleShape),
            contentAlignment = Alignment.CenterStart,
        ) {
            Box(Modifier.offset(x = x).size(16.dp).background(c.switchThumb(checked), CircleShape))
        }
    }
}

/** The web's Checkbox: 16dp, sm radius, `input` border; checked = primary fill with a check. */
@Composable
fun StCheckbox(
    checked: Boolean,
    onCheckedChange: ((Boolean) -> Unit)?,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(4.dp)
    val toggle = if (onCheckedChange != null) {
        Modifier.minimumInteractiveComponentSize().toggleable(checked, enabled = enabled, role = Role.Checkbox, onValueChange = onCheckedChange)
    } else Modifier
    Box(modifier.then(toggle).let { if (testTag != null) it.testTag(testTag) else it }, contentAlignment = Alignment.Center) {
        Box(
            Modifier.alpha(if (enabled) 1f else 0.5f).size(16.dp)
                .background(if (checked) c.primary else if (c.isDark) c.input.copy(alpha = 0.3f) else Color.Transparent, shape)
                .border(1.dp, if (checked) c.primary else c.controlBorder, shape),
            contentAlignment = Alignment.Center,
        ) {
            if (checked) Icon(LucideIcons.Check, contentDescription = null, tint = c.primaryFg, modifier = Modifier.size(14.dp))
        }
    }
}

/**
 * A full-width row: label (and muted description) on the left, a switch on the
 * right; the whole row toggles, at least 44dp tall.
 */
@Composable
fun StSwitchRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    description: String? = null,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val c = LocalStColors.current
    Row(
        modifier.fillMaxWidth().heightIn(min = StSize.control)
            .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onCheckedChange)
            .let { if (testTag != null) it.testTag(testTag) else it }
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelLarge, color = if (enabled) c.foreground else c.mutedFg)
            if (description != null) Text(description, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
        StSwitch(checked, null, enabled = enabled)
    }
}

/** A checkbox with its label; the whole row toggles. */
@Composable
fun StCheckboxRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    testTag: String? = null,
) {
    val c = LocalStColors.current
    Row(
        modifier.heightIn(min = StSize.control)
            .toggleable(checked, enabled = enabled, role = Role.Checkbox, onValueChange = onCheckedChange)
            .let { if (testTag != null) it.testTag(testTag) else it },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        StCheckbox(checked, null, enabled = enabled)
        Text(label, style = MaterialTheme.typography.bodyMedium, color = if (enabled) c.foreground else c.mutedFg)
    }
}
