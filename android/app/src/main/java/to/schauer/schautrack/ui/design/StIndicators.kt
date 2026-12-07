package to.schauer.schautrack.ui.design

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StColors
import to.schauer.schautrack.ui.theme.StRadius

enum class StBadgeVariant { Default, Secondary, Outline, Destructive }

/** (fill, text, border) per badge variant. */
fun stBadgeColors(v: StBadgeVariant, c: StColors): Triple<Color, Color, Color> = when (v) {
    StBadgeVariant.Default -> Triple(c.primary, c.primaryFg, Color.Transparent)
    StBadgeVariant.Secondary -> Triple(c.secondary, c.secondaryFg, Color.Transparent)
    StBadgeVariant.Outline -> Triple(Color.Transparent, c.foreground, c.border)
    StBadgeVariant.Destructive -> Triple(c.destructive, c.destructiveFg, Color.Transparent)
}

/** The web's Badge: a pill, 12sp medium, px 8 / py 2. */
@Composable
fun StBadge(text: String, modifier: Modifier = Modifier, variant: StBadgeVariant = StBadgeVariant.Default) {
    val (fill, fg, border) = stBadgeColors(variant, LocalStColors.current)
    Text(
        text,
        modifier = modifier.clip(CircleShape).background(fill, CircleShape).border(1.dp, border, CircleShape)
            .padding(horizontal = 8.dp, vertical = 2.dp),
        style = MaterialTheme.typography.labelMedium,
        color = fg,
    )
}

/** The web's Progress: an 8dp pill, primary/20 track (or [track]), primary fill. [progress] 0..1. */
@Composable
fun StProgress(progress: Float, modifier: Modifier = Modifier, track: Color? = null) {
    val c = LocalStColors.current
    val p = progress.coerceIn(0f, 1f)
    Box(
        modifier.fillMaxWidth().height(8.dp).clip(CircleShape).background(track ?: c.primary.copy(alpha = 0.2f))
            .semantics { progressBarRangeInfo = ProgressBarRangeInfo(p, 0f..1f) },
    ) {
        Box(Modifier.fillMaxHeight().fillMaxWidth(p).background(c.primary))
    }
}

/** The web's Skeleton: an `accent` block that pulses. */
@Composable
fun StSkeleton(modifier: Modifier = Modifier, shape: Shape = RoundedCornerShape(StRadius.md)) {
    val pulse by rememberInfiniteTransition(label = "skeleton").animateFloat(
        initialValue = 1f, targetValue = 0.5f,
        animationSpec = infiniteRepeatable(tween(1000), RepeatMode.Reverse), label = "skeleton-alpha",
    )
    Box(modifier.alpha(pulse).clip(shape).background(LocalStColors.current.accent))
}

/** The web's Separator: a 1dp `border` line. */
@Composable
fun StSeparator(modifier: Modifier = Modifier, vertical: Boolean = false) {
    val c = LocalStColors.current
    Box(if (vertical) modifier.width(1.dp).fillMaxHeight().background(c.border) else modifier.fillMaxWidth().height(1.dp).background(c.border))
}

/** A row label / value pair, muted label, as list rows use. */
@Composable
fun StKeyValue(label: String, value: String, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        Text(value, style = MaterialTheme.typography.bodyMedium, color = c.foreground)
    }
}
