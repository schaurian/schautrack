package to.schauer.schautrack.ui.design

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.White
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/**
 * The web Button's variants, plus `DestructiveOutline` (the Danger zone and delete confirms)
 * and `DestructiveGhost`, the web's `ghost text-destructive` row action (a list row's Remove).
 */
enum class StButtonVariant { Default, Outline, Secondary, Ghost, Link, Destructive, DestructiveOutline, DestructiveGhost }

/** The web Button's sizes at mobile width: default and sm are 44dp tall (touch target), lg 48, icon 44×44. */
enum class StButtonSize(val height: Dp, val padding: PaddingValues) {
    Default(StSize.control, PaddingValues(horizontal = 16.dp)),
    Sm(StSize.control, PaddingValues(horizontal = 12.dp)),
    Lg(StSize.controlLg, PaddingValues(horizontal = 24.dp)),
    Icon(StSize.control, PaddingValues(0.dp)),
}

/** Resolved colours of one variant; [border] null = no border. */
data class StButtonColors(val container: Color, val content: Color, val border: Color?)

/**
 * The variant → colour table, as the web's button.tsx: red is `destructive`
 * only; a filled destructive button has white text (60% fill in dark).
 */
fun stButtonColors(variant: StButtonVariant, c: StColors): StButtonColors = when (variant) {
    StButtonVariant.Default -> StButtonColors(c.primary, c.primaryFg, null)
    StButtonVariant.Outline -> StButtonColors(if (c.isDark) c.input.copy(alpha = 0.3f) else c.background, c.foreground, if (c.isDark) c.input else c.border)
    StButtonVariant.Secondary -> StButtonColors(c.secondary, c.secondaryFg, null)
    StButtonVariant.Ghost -> StButtonColors(Color.Transparent, c.foreground, null)
    StButtonVariant.Link -> StButtonColors(Color.Transparent, c.primary, null)
    StButtonVariant.Destructive -> StButtonColors(if (c.isDark) c.destructive.copy(alpha = 0.6f) else c.destructive, White, null)
    StButtonVariant.DestructiveOutline -> StButtonColors(Color.Transparent, c.destructiveText, c.destructive)
    StButtonVariant.DestructiveGhost -> StButtonColors(Color.Transparent, c.destructiveText, null)
}

/**
 * Disabled, as the web's button.tsx: a solid neutral state rather than the
 * brand colour at half opacity (muddy on the dark base). Filled variants turn
 * muted with muted text; outline, ghost and link keep their surface and mute
 * the text.
 */
fun stButtonDisabledColors(variant: StButtonVariant, c: StColors): StButtonColors {
    val on = stButtonColors(variant, c)
    return when (variant) {
        StButtonVariant.Default, StButtonVariant.Secondary, StButtonVariant.Destructive -> StButtonColors(c.muted, c.mutedFg, null)
        StButtonVariant.Outline -> StButtonColors(on.container, c.mutedFg, on.border)
        StButtonVariant.DestructiveOutline -> StButtonColors(on.container, c.mutedFg, if (c.isDark) c.input else c.border)
        StButtonVariant.Ghost, StButtonVariant.Link, StButtonVariant.DestructiveGhost -> StButtonColors(Color.Transparent, c.mutedFg, null)
    }
}

/**
 * Disabled, as the web's button.tsx: a solid neutral state rather than the
 * brand colour at half opacity (muddy on the dark base). Filled variants turn
 * muted with muted text; outline, ghost and link keep their surface and mute
 * the text.
 */
fun stButtonDisabledColors(variant: StButtonVariant, c: StColors): StButtonColors {
    val on = stButtonColors(variant, c)
    return when (variant) {
        StButtonVariant.Default, StButtonVariant.Secondary, StButtonVariant.Destructive -> StButtonColors(c.muted, c.mutedFg, null)
        StButtonVariant.Outline -> StButtonColors(on.container, c.mutedFg, on.border)
        StButtonVariant.DestructiveOutline -> StButtonColors(on.container, c.mutedFg, if (c.isDark) c.input else c.border)
        StButtonVariant.Ghost, StButtonVariant.Link -> StButtonColors(Color.Transparent, c.mutedFg, null)
    }
}

/**
 * The one button. [loading] shows a spinner in front of the label and blocks
 * clicks (the web's LoadingButton); it keeps its colours, since it is working,
 * not unavailable. Disabled uses [stButtonDisabledColors].
 */
@Composable
fun StButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    variant: StButtonVariant = StButtonVariant.Default,
    size: StButtonSize = StButtonSize.Default,
    enabled: Boolean = true,
    loading: Boolean = false,
    content: @Composable RowScope.() -> Unit,
) {
    val c = LocalStColors.current
    val colors = stButtonColors(variant, c)
    val off = if (loading) colors else stButtonDisabledColors(variant, c)
    val active = enabled && !loading
    Button(
        onClick = onClick,
        enabled = active,
        modifier = modifier.defaultMinSize(minWidth = if (size == StButtonSize.Icon) size.height else 0.dp, minHeight = size.height)
            .let { if (size == StButtonSize.Icon) it.size(size.height) else it },
        shape = RoundedCornerShape(StRadius.md),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.container, contentColor = colors.content,
            disabledContainerColor = off.container,
            disabledContentColor = off.content,
        ),
        border = (if (active) colors.border else off.border)?.let { BorderStroke(1.dp, it) },
        contentPadding = size.padding,
        elevation = null,
    ) {
        androidx.compose.foundation.layout.Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
        ) {
            if (loading) {
                CircularProgressIndicator(Modifier.size(16.dp).testTag("button-spinner"), color = LocalContentColor.current, strokeWidth = 2.dp)
            }
            content()
        }
    }
}

/** A text button; [icon] goes in front of the label. */
@Composable
fun StButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    variant: StButtonVariant = StButtonVariant.Default,
    size: StButtonSize = StButtonSize.Default,
    enabled: Boolean = true,
    loading: Boolean = false,
    icon: ImageVector? = null,
    /** After the label, for direction ("Today →"), as the web places lucide's ArrowRight. */
    trailingIcon: ImageVector? = null,
) {
    StButton(onClick, modifier, variant, size, enabled, loading) {
        if (icon != null && !loading) Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
        Text(
            text,
            style = MaterialTheme.typography.labelLarge,
            textDecoration = if (variant == StButtonVariant.Link) TextDecoration.Underline else null,
        )
        if (trailingIcon != null && !loading) Icon(trailingIcon, contentDescription = null, modifier = Modifier.size(16.dp))
    }
}

/** A 44×44 icon button with an accessible label. */
@Composable
fun StIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    variant: StButtonVariant = StButtonVariant.Ghost,
    enabled: Boolean = true,
) {
    StButton(onClick, modifier, variant, StButtonSize.Icon, enabled) {
        Icon(icon, contentDescription = contentDescription, modifier = Modifier.size(20.dp))
    }
}
