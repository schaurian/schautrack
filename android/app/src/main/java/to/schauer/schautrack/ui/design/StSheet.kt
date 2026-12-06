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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.material3.ModalBottomSheetProperties
import to.schauer.schautrack.BuildConfig
import to.schauer.schautrack.R
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * FLAG_SECURE for a sheet showing a secret, in release builds. Debug builds
 * (the e2e flows and their screenshots) leave it off: a secure window
 * screenshots black. The web shows the same data, so this is defence in depth.
 */
fun secureSheetPolicy(secure: Boolean, debug: Boolean): SecureFlagPolicy =
    if (secure && !debug) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit

/**
 * Where a toast inside a sheet goes so it never covers an action: above the
 * footer when there is one (the toast is lifted by its height), else the body
 * gets the toast's height as room at its end, so the last row (the barcode
 * result's Add entry, for one) sits above the toast. Returns (lift, room).
 */
fun sheetToastClearance(footerHeight: Dp?, toastHeight: Dp, toastShown: Boolean): Pair<Dp, Dp> = when {
    footerHeight != null -> footerHeight to 0.dp
    toastShown -> 0.dp to toastHeight
    else -> 0.dp to 0.dp
}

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
    /** Shows a secret (a new API token, a TOTP seed): kept out of screenshots and the recents thumbnail. */
    secure: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = LocalStColors.current
    val policy = secureSheetPolicy(secure, BuildConfig.DEBUG)
    val toasts = LocalStToastState.current
    val level = remember { toasts.sheetDepth + 1 }
    DisposableEffect(Unit) {
        toasts.enterSheet()
        onDispose { toasts.leaveSheet() }
    }
    val wide = LocalConfiguration.current.screenWidthDp >= SHEET_DIALOG_MIN_WIDTH_DP

    // A toast in a sheet floats just above its footer, never over the footer's action (review round 1).
    val density = androidx.compose.ui.platform.LocalDensity.current
    var footerHeight by remember { androidx.compose.runtime.mutableStateOf(0.dp) }
    var toastHeight by remember { androidx.compose.runtime.mutableStateOf(0.dp) }
    val (toastLift, toastRoom) = sheetToastClearance(
        footerHeight.takeIf { footer != null }, toastHeight, toasts.current != null && toasts.isShownAt(level),
    )
    val body: @Composable () -> Unit = {
        CompositionLocalProvider(LocalContentColor provides c.foreground) {
            Box {
                Column(modifier.fillMaxWidth().let { if (testTag != null) it.testTag(testTag) else it }) {
                    SheetHeader(title, description, onBack, onDismissRequest, wide)
                    Column(
                        Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())
                            .padding(horizontal = if (wide) 24.dp else 16.dp).padding(bottom = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        content()
                        if (toastRoom > 0.dp) Spacer(Modifier.height(toastRoom))
                    }
                    if (footer != null) {
                        StSeparator()
                        Column(
                            Modifier.fillMaxWidth()
                                .onSizeChanged { footerHeight = with(density) { it.height.toDp() } }
                                .background(c.background)
                                .padding(horizontal = if (wide) 24.dp else 16.dp)
                                .padding(top = 12.dp, bottom = if (wide) 24.dp else 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            content = footer,
                        )
                    }
                }
                StToastHost(
                    toasts,
                    Modifier.align(Alignment.BottomCenter).padding(bottom = toastLift)
                        .onSizeChanged { toastHeight = with(density) { it.height.toDp() } },
                    level,
                )
            }
        }
    }

    if (wide) {
        Dialog(onDismissRequest = onDismissRequest, properties = DialogProperties(usePlatformDefaultWidth = false, securePolicy = policy)) {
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
            properties = ModalBottomSheetProperties(securePolicy = policy),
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
