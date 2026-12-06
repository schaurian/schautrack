package to.schauer.schautrack.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import to.schauer.schautrack.R
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/** Below this width a sheet is a bottom drawer, from it a centred dialog (Decided question 6). */
const val SHEET_DIALOG_MIN_WIDTH_DP = 600

/**
 * The web's ResponsiveDialog: a ModalBottomSheet below 600dp width (lg top
 * radius, 100×8dp muted handle), a centred dialog from 600dp. Header: an
 * optional Back slot, the title, a Close button. The body scrolls; [footer] is
 * a sticky action row with a top border. System Back dismisses.
 * Add-food views replace the body ([onBack] shows the Back button); sheets never stack.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StSheet(
    onDismissRequest: () -> Unit,
    title: String,
    modifier: Modifier = Modifier,
    description: String? = null,
    onBack: (() -> Unit)? = null,
    footer: (@Composable ColumnScope.() -> Unit)? = null,
    testTag: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = LocalStColors.current
    val toasts = LocalStToastState.current
    val level = remember { toasts.sheetDepth + 1 }
    DisposableEffect(Unit) {
        toasts.enterSheet()
        onDispose { toasts.leaveSheet() }
    }
    val wide = LocalConfiguration.current.screenWidthDp >= SHEET_DIALOG_MIN_WIDTH_DP

    val body: @Composable () -> Unit = {
        CompositionLocalProvider(LocalContentColor provides c.foreground) {
            Box {
                Column(modifier.fillMaxWidth().let { if (testTag != null) it.testTag(testTag) else it }) {
                    SheetHeader(title, description, onBack, onDismissRequest, wide)
                    Column(
                        Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())
                            .padding(horizontal = if (wide) 24.dp else 16.dp).padding(bottom = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                        content = content,
                    )
                    if (footer != null) {
                        StSeparator()
                        Column(
                            Modifier.fillMaxWidth().background(c.background)
                                .padding(horizontal = if (wide) 24.dp else 16.dp)
                                .padding(top = 12.dp, bottom = if (wide) 24.dp else 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            content = footer,
                        )
                    }
                }
                StToastHost(toasts, Modifier.align(Alignment.BottomCenter), level)
            }
        }
    }

    if (wide) {
        Dialog(onDismissRequest = onDismissRequest, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            val shape = RoundedCornerShape(StRadius.lg)
            Box(
                Modifier.widthIn(max = 512.dp).padding(16.dp).background(c.background, shape).border(1.dp, c.border, shape)
                    .heightIn(max = (LocalConfiguration.current.screenHeightDp * 0.85f).dp),
            ) { body() }
        }
    } else {
        ModalBottomSheet(
            onDismissRequest = onDismissRequest,
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            shape = RoundedCornerShape(topStart = StRadius.lg, topEnd = StRadius.lg),
            containerColor = c.background,
            contentColor = c.foreground,
            tonalElevation = 0.dp,
            dragHandle = {
                Box(Modifier.padding(top = 16.dp, bottom = 8.dp).size(width = 100.dp, height = 8.dp).background(c.muted, CircleShape))
            },
        ) {
            Column(Modifier.windowInsetsPadding(WindowInsets.navigationBars).imePadding()) { body() }
        }
    }
}

@Composable
private fun SheetHeader(title: String, description: String?, onBack: (() -> Unit)?, onClose: () -> Unit, wide: Boolean) {
    val c = LocalStColors.current
    val h = if (wide) 24.dp else 16.dp
    Column(Modifier.fillMaxWidth().padding(horizontal = h).padding(top = if (wide) 24.dp else 8.dp, bottom = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (onBack != null) {
                StIconButton(LucideIcons.ChevronLeft, stringResource(R.string.common__ui_back), onBack, Modifier.testTag("sheet-back"))
            }
            Text(
                title, Modifier.weight(1f).semantics { heading() },
                style = MaterialTheme.typography.titleMedium, color = c.foreground,
            )
            StIconButton(LucideIcons.X, stringResource(R.string.common__ui_close), onClose, Modifier.testTag("sheet-close"))
        }
        if (description != null) {
            Spacer(Modifier.height(4.dp))
            Text(description, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
    }
}
