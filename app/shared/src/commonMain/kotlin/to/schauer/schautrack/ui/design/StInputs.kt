package to.schauer.schautrack.ui.design

import androidx.compose.foundation.background
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/** Field border: `input`, `ring` when focused, `destructive` when invalid (the web's aria-invalid). */
fun stFieldBorder(c: StColors, focused: Boolean, isError: Boolean): Color = when {
    isError -> c.destructive
    focused -> c.ring
    else -> c.input
}

/** Field fill: transparent in light, input/30 in dark, as the web's Input. */
fun stFieldFill(c: StColors): Color = if (c.isDark) c.input.copy(alpha = 0.3f) else Color.Transparent

/** The web's Label: text-sm font-medium. */
@Composable
fun StLabel(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier = modifier, style = MaterialTheme.typography.labelLarge, color = LocalStColors.current.foreground)
}

/** A helper or error line under a field: muted, or destructive text when [isError]. */
@Composable
fun StHelperText(text: String, isError: Boolean = false, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    Text(text, modifier = modifier, style = MaterialTheme.typography.bodyMedium, color = if (isError) c.destructiveText else c.mutedFg)
}

@Composable
private fun FieldFrame(
    label: String?,
    helper: String?,
    isError: Boolean,
    modifier: Modifier,
    content: @Composable () -> Unit,
) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (label != null) StLabel(label)
        content()
        if (helper != null) StHelperText(helper, isError)
    }
}

/**
 * The web's Input: 44dp, md radius, 1dp `input` border, `ring` border when
 * focused, 16sp text, placeholder in muted-foreground.
 */
/** The web's disabled:opacity-50 for a whole input. */
fun stFieldAlpha(enabled: Boolean): Float = if (enabled) 1f else 0.5f

@Composable
fun StTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    helper: String? = null,
    isError: Boolean = false,
    enabled: Boolean = true,
    singleLine: Boolean = true,
    minHeight: Dp = StSize.control,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    textAlign: TextAlign = TextAlign.Start,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    fieldModifier: Modifier = Modifier,
) {
    val c = LocalStColors.current
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val shape = RoundedCornerShape(StRadius.md)
    FieldFrame(label, helper, isError, modifier) {
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            enabled = enabled,
            singleLine = singleLine,
            textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.foreground, textAlign = textAlign),
            cursorBrush = SolidColor(c.foreground),
            keyboardOptions = keyboardOptions,
            keyboardActions = keyboardActions,
            visualTransformation = visualTransformation,
            interactionSource = interaction,
            modifier = fieldModifier.fillMaxWidth().heightIn(min = minHeight),
            decorationBox = { inner ->
                Row(
                    // The whole field fades when disabled, frame and placeholder
                    // too: dimming only the text left an empty disabled field
                    // looking enabled (design review r1 #17).
                    Modifier.fillMaxWidth().heightIn(min = minHeight).alpha(stFieldAlpha(enabled))
                        .background(stFieldFill(c), shape)
                        .border(1.dp, stFieldBorder(c, focused, isError), shape)
                        .padding(horizontal = 12.dp, vertical = if (singleLine) 0.dp else 8.dp),
                    verticalAlignment = if (singleLine) Alignment.CenterVertically else Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    leading?.invoke()
                    Box(Modifier.weight(1f), contentAlignment = if (singleLine) Alignment.CenterStart else Alignment.TopStart) {
                        if (value.isEmpty() && placeholder != null) {
                            Text(placeholder, style = MaterialTheme.typography.bodyLarge, color = c.mutedFg, modifier = Modifier.fillMaxWidth(), textAlign = textAlign)
                        }
                        inner()
                    }
                    trailing?.invoke()
                }
            },
        )
    }
}

/** The web's Textarea: same frame, at least 64dp tall, grows with its text. */
@Composable
fun StTextArea(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    helper: String? = null,
    isError: Boolean = false,
    enabled: Boolean = true,
    minHeight: Dp = 64.dp,
    fieldModifier: Modifier = Modifier,
) = StTextField(
    value, onValueChange, modifier, label, placeholder, helper, isError, enabled,
    singleLine = false, minHeight = minHeight, fieldModifier = fieldModifier,
)

/**
 * The web's Select: a field-shaped trigger with a chevron that opens a
 * popover-coloured menu. [options] are (value, label) pairs.
 */
@Composable
fun <T> StSelect(
    value: T,
    options: List<Pair<T, String>>,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    helper: String? = null,
    enabled: Boolean = true,
    placeholder: String? = null,
    testTag: String? = null,
) {
    val c = LocalStColors.current
    var open by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(StRadius.md)
    val current = options.firstOrNull { it.first == value }?.second
    FieldFrame(label, helper, false, modifier) {
        Box {
            Row(
                Modifier.fillMaxWidth().heightIn(min = StSize.control)
                    .background(stFieldFill(c), shape)
                    .border(1.dp, stFieldBorder(c, open, false), shape)
                    .clickable(enabled = enabled, role = Role.DropdownList) { open = true }
                    .let { if (testTag != null) it.testTag(testTag) else it }
                    .padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    current ?: placeholder.orEmpty(),
                    style = MaterialTheme.typography.bodyLarge,
                    color = if (current == null) c.mutedFg else if (enabled) c.foreground else c.foreground.copy(alpha = 0.5f),
                    // One line, cut with an ellipsis (the web's SelectValue line-clamp-1): a long email never wraps.
                    maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Icon(LucideIcons.ChevronDown, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
            }
            DropdownMenu(
                expanded = open,
                onDismissRequest = { open = false },
                containerColor = c.popover,
                shape = shape,
                border = androidx.compose.foundation.BorderStroke(1.dp, c.border),
                tonalElevation = 0.dp,
            ) {
                for ((v, text) in options) {
                    DropdownMenuItem(
                        text = { Text(text, style = MaterialTheme.typography.bodyMedium, color = c.popoverFg) },
                        trailingIcon = if (v == value) {
                            { Icon(LucideIcons.Check, contentDescription = null, tint = c.popoverFg, modifier = Modifier.size(16.dp)) }
                        } else null,
                        onClick = { open = false; onSelect(v) },
                    )
                }
            }
        }
    }
}

/**
 * The web's QuantityStepper: one segmented control "− 3× +" (input border on a
 * half-muted fill), not typed into. [value] is the caller's text; the buttons
 * step by [step] within [min]..[max]; [decreaseLabel] / [increaseLabel] are
 * what a screen reader says for them.
 */
@Composable
fun QuantityStepper(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    step: Int = 1,
    min: Int = 1,
    max: Int = 99,
    decreaseLabel: String = "−",
    increaseLabel: String = "+",
    enabled: Boolean = true,
    testTag: String = "quantity-stepper",
) {
    val c = LocalStColors.current
    val n = (value.toIntOrNull() ?: min).coerceIn(min, max)
    val shape = RoundedCornerShape(StRadius.md)
    Row(
        modifier.height(StSize.control).clip(shape).border(1.dp, c.input, shape).background(c.muted.copy(alpha = 0.5f)).testTag(testTag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        StepperSegment("−", decreaseLabel, enabled && n > min, "$testTag-dec") { onValueChange((n - step).coerceIn(min, max).toString()) }
        Text(
            "$n×", Modifier.widthIn(min = 40.dp).padding(horizontal = 4.dp).testTag("$testTag-value"),
            textAlign = TextAlign.Center, color = c.foreground,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium, fontFeatureSettings = "tnum"),
        )
        StepperSegment("+", increaseLabel, enabled && n < max, "$testTag-inc") { onValueChange((n + step).coerceIn(min, max).toString()) }
    }
}

@Composable
private fun StepperSegment(glyph: String, label: String, enabled: Boolean, tag: String, onClick: () -> Unit) {
    val c = LocalStColors.current
    Box(
        Modifier.fillMaxHeight().widthIn(min = StSize.control)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .semantics { contentDescription = label }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Text(glyph, style = MaterialTheme.typography.bodyLarge, color = c.foreground.copy(alpha = if (enabled) 0.8f else 0.3f))
    }
}
