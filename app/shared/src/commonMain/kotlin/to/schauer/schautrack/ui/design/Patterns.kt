package to.schauer.schautrack.ui.design

import to.schauer.schautrack.resources.*
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * The page title bar (web PageHeader below lg): background at 95%, 1dp bottom
 * border, 24sp semibold title with optional muted [description], [actions] on
 * the right and [below] under the title row (the Today view switcher).
 */
@Composable
fun PageHeader(
    title: String,
    modifier: Modifier = Modifier,
    description: String? = null,
    statusBarInset: Boolean = true,
    actions: (@Composable RowScope.() -> Unit)? = null,
    below: (@Composable ColumnScope.() -> Unit)? = null,
) {
    val c = LocalStColors.current
    Column(
        modifier.fillMaxWidth().background(c.background.copy(alpha = 0.95f))
            .let { if (statusBarInset) it.windowInsetsPadding(WindowInsets.statusBars) else it }
            .testTag("page-header"),
    ) {
        Column(Modifier.padding(horizontal = 16.dp).padding(top = 12.dp, bottom = 12.dp)) {
            // A flow row, so at large font sizes the actions (Today's date pager) move under the
            // title instead of squeezing it to "T…"; a title too long even for a line of its own
            // shrinks before it ellipsizes.
            FlowRow(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    val style = MaterialTheme.typography.headlineSmall
                    Text(
                        title, Modifier.testTag("page-header-title").semantics { heading() }, style = style,
                        color = c.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        autoSize = TextAutoSize.StepBased(minFontSize = 16.sp, maxFontSize = style.fontSize),
                    )
                    if (description != null) {
                        Text(description, Modifier.padding(top = 2.dp), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                    }
                }
                if (actions != null) Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically, content = actions)
            }
            if (below != null) Column(Modifier.padding(top = 12.dp), content = below)
        }
        StSeparator()
    }
}

/** Centred icon in a muted circle, title, optional body and one action. */
@Composable
fun EmptyState(
    icon: ImageVector,
    title: String,
    modifier: Modifier = Modifier,
    body: String? = null,
    action: (@Composable () -> Unit)? = null,
) {
    val c = LocalStColors.current
    Column(
        modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 48.dp).testTag("empty-state"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(Modifier.size(48.dp).background(c.muted, CircleShape).border(1.dp, c.border, CircleShape), contentAlignment = Alignment.Center) {
            Icon(icon, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(24.dp))
        }
        Column(Modifier.widthIn(max = 384.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = c.foreground, textAlign = TextAlign.Center)
            if (body != null) Text(body, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, textAlign = TextAlign.Center)
        }
        if (action != null) Box(Modifier.padding(top = 8.dp)) { action() }
    }
}

/**
 * A load that failed (web ErrorState): alert icon, title, body (an offline hint
 * when [offline]), "Try again", and the raw [detail] under a "Details" toggle.
 */
@Composable
fun ErrorState(
    onRetry: () -> Unit,
    modifier: Modifier = Modifier,
    detail: String? = null,
    retrying: Boolean = false,
    offline: Boolean = false,
) {
    val c = LocalStColors.current
    var open by rememberSaveable { mutableStateOf(false) }
    StCard(modifier.padding(vertical = 32.dp).widthIn(max = 448.dp).testTag("error-state")) {
        Column(Modifier.fillMaxWidth().padding(8.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Icon(LucideIcons.CircleAlert, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(32.dp))
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(Res.string.common__ui_errorstate_title), style = MaterialTheme.typography.titleMedium, color = c.foreground, textAlign = TextAlign.Center)
                Text(
                    stringResource(if (offline) Res.string.common__queryerror_offline else Res.string.common__ui_errorstate_body),
                    style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, textAlign = TextAlign.Center,
                )
            }
            StButton(stringResource(Res.string.common__ui_errorstate_retry), onRetry, loading = retrying, modifier = Modifier.testTag("error-retry"))
            if (!detail.isNullOrBlank()) {
                Row(
                    Modifier.heightIn(min = 44.dp).clickable { open = !open }.padding(horizontal = 8.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(stringResource(Res.string.common__ui_errorstate_details), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                    Icon(LucideIcons.ChevronDown, null, tint = c.mutedFg, modifier = Modifier.size(16.dp).rotate(if (open) 180f else 0f))
                }
                AnimatedVisibility(open) {
                    Text(
                        detail, Modifier.fillMaxWidth().background(c.muted, RoundedCornerShape(StRadius.md)).padding(12.dp),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), color = c.mutedFg,
                    )
                }
            }
        }
    }
}

enum class PageSkeletonVariant { Dashboard, List, Form }

/** Loading placeholder shaped like the page that is coming (web PageSkeleton). */
@Composable
fun PageSkeleton(variant: PageSkeletonVariant, modifier: Modifier = Modifier) {
    val loading = stringResource(Res.string.common__ui_loading)
    val c = LocalStColors.current
    val xl = RoundedCornerShape(StRadius.xl)
    Column(
        modifier.fillMaxWidth().padding(16.dp).semantics { contentDescription = loading }.testTag("page-skeleton"),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        StSkeleton(Modifier.height(32.dp).fillMaxWidth(0.45f))
        when (variant) {
            PageSkeletonVariant.Dashboard -> {
                Row(
                    Modifier.fillMaxWidth().border(1.dp, c.border, xl).padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(20.dp), verticalAlignment = Alignment.CenterVertically,
                ) {
                    StSkeleton(Modifier.size(112.dp), CircleShape)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        StSkeleton(Modifier.height(12.dp).fillMaxWidth())
                        StSkeleton(Modifier.height(12.dp).fillMaxWidth(0.8f))
                        StSkeleton(Modifier.height(12.dp).fillMaxWidth(0.6f))
                    }
                }
                repeat(3) { StSkeleton(Modifier.height(56.dp).fillMaxWidth(), xl) }
                StSkeleton(Modifier.height(128.dp).fillMaxWidth(), xl)
            }
            PageSkeletonVariant.List -> repeat(4) { StSkeleton(Modifier.height(64.dp).fillMaxWidth(), xl) }
            PageSkeletonVariant.Form -> Column(
                Modifier.fillMaxWidth().border(1.dp, c.border, xl).padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                repeat(3) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        StSkeleton(Modifier.height(16.dp).fillMaxWidth(0.3f))
                        StSkeleton(Modifier.height(44.dp).fillMaxWidth())
                    }
                }
                StSkeleton(Modifier.height(44.dp).fillMaxWidth(0.35f))
            }
        }
    }
}

/** A section heading inside a page (Settings groups, Account groups): 16sp semibold. */
@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium, color = LocalStColors.current.foreground)
}
