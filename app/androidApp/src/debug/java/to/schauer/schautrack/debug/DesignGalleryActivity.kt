package to.schauer.schautrack.debug

import to.schauer.schautrack.resources.*
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.design.ChartSeries
import to.schauer.schautrack.ui.design.DayDot
import to.schauer.schautrack.ui.design.DotStatus
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LineChart
import to.schauer.schautrack.ui.design.LineDash
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.Logo
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.MacroBar
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.QuantityStepper
import to.schauer.schautrack.ui.design.SectionTitle
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StCheckboxRow
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StProgress
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StSwitchRow
import to.schauer.schautrack.ui.design.StTabs
import to.schauer.schautrack.ui.design.StTextArea
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToastHost
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.design.Status
import to.schauer.schautrack.ui.design.StatusRing
import to.schauer.schautrack.ui.theme.DarkBase
import to.schauer.schautrack.ui.theme.DarkBasePresets
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref

/** Light, or dark on one of the three base presets. */
enum class GalleryMode(val pref: ThemePref, val base: Color) {
    Light(ThemePref.Light, DarkBase),
    Dark(ThemePref.Dark, DarkBase),
    Black(ThemePref.Dark, DarkBasePresets[0]),
    Graphite(ThemePref.Dark, DarkBasePresets[2]),
}

/**
 * Debug-only gallery of every ui/design component (Task A1 verification).
 * adb: am start -n <appId>/to.schauer.schautrack.debug.DesignGalleryActivity
 *      --es mode light|dark|black|graphite --es section <one of GALLERY_SECTIONS>
 */
class DesignGalleryActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val mode = GalleryMode.entries.firstOrNull { it.name.equals(intent.getStringExtra("mode"), ignoreCase = true) } ?: GalleryMode.Light
        val section = intent.getStringExtra("section")
        setContent { DesignGallery(mode, section) }
    }
}

val GALLERY_SECTIONS = listOf(
    "type", "buttons", "inputs", "cards", "tabs", "toggles", "indicators", "status", "chart",
    "patterns", "error", "skeleton", "icons", "overlays", "login",
)

@Composable
fun DesignGallery(initial: GalleryMode = GalleryMode.Light, section: String? = null) {
    var mode by remember { mutableStateOf(initial) }
    val toasts = remember { StToastState() }
    val activity = androidx.activity.compose.LocalActivity.current as? ComponentActivity
    androidx.compose.runtime.LaunchedEffect(mode) {
        val t = android.graphics.Color.TRANSPARENT
        activity?.enableEdgeToEdge(
            statusBarStyle = if (mode.pref == ThemePref.Light) androidx.activity.SystemBarStyle.light(t, t) else androidx.activity.SystemBarStyle.dark(t),
            navigationBarStyle = if (mode.pref == ThemePref.Light) androidx.activity.SystemBarStyle.light(t, t) else androidx.activity.SystemBarStyle.dark(t),
        )
    }
    SchautrackTheme(pref = mode.pref, darkBase = mode.base) {
        CompositionLocalProvider(LocalStToastState provides toasts) {
            val c = LocalStColors.current
            Box(Modifier.fillMaxSize().background(c.background)) {
                Column(Modifier.fillMaxSize()) {
                    PageHeader(
                        title = "Design gallery",
                        description = "${mode.name}${if (section != null) " · $section" else ""}",
                    ) {
                        StToggleGroup(mode, GalleryMode.entries.map { it to it.name }, { mode = it }, fill = true, modifier = Modifier.fillMaxWidth())
                    }
                    Column(
                        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)
                            .windowInsetsPadding(WindowInsets.safeDrawing.only(androidx.compose.foundation.layout.WindowInsetsSides.Bottom)),
                        verticalArrangement = Arrangement.spacedBy(24.dp),
                    ) {
                        for (s in GALLERY_SECTIONS) if (section == null || section == s) GallerySection(s)
                    }
                }
                StToastHost(toasts, Modifier.align(Alignment.BottomCenter).windowInsetsPadding(WindowInsets.safeDrawing))
            }
        }
    }
}

@Composable
private fun Group(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(title)
        content()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GallerySection(name: String) {
    val c = LocalStColors.current
    when (name) {
        "type" -> Group("Typography") {
            Text("1,240", style = MaterialTheme.typography.displaySmall)
            Text("Page title", style = MaterialTheme.typography.headlineSmall)
            Text("Card title", style = MaterialTheme.typography.titleMedium)
            Text("Body text, 16sp Noto Sans.", style = MaterialTheme.typography.bodyLarge)
            Text("Secondary text, 14sp.", style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            Text("Caption, 12sp.", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
        }
        "buttons" -> Group("Buttons") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (v in StButtonVariant.entries) StButton(v.name, {}, variant = v)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StButton("Small", {}, size = StButtonSize.Sm)
                StButton("Large", {}, size = StButtonSize.Lg)
                StButton("Add food", {}, icon = LucideIcons.Plus)
                StIconButton(LucideIcons.Pencil, "Edit", {}, variant = StButtonVariant.Outline)
                StIconButton(LucideIcons.Trash, "Delete", {})
                StButton("Saving", {}, loading = true)
                StButton("Disabled", {}, enabled = false)
                StButton("Disabled outline", {}, enabled = false, variant = StButtonVariant.Outline)
            }
            StButton(stringResource(Res.string.common__ui_save), {}, modifier = Modifier.fillMaxWidth())
        }
        "inputs" -> Group("Inputs") {
            var text by remember { mutableStateOf("") }
            var filled by remember { mutableStateOf("Oatmeal") }
            var notes by remember { mutableStateOf("") }
            var qty by remember { mutableStateOf("1") }
            var unit by remember { mutableStateOf("kg") }
            StTextField(text, { text = it }, label = "Name", placeholder = "e.g. Banana")
            StTextField(filled, { filled = it }, label = "Filled")
            StTextField("abc", {}, label = "Calories", helper = "Enter a number.", isError = true)
            StTextField("", {}, label = "Disabled", placeholder = "Not editable", enabled = false)
            StTextArea(notes, { notes = it }, label = "Note", placeholder = "How was today?")
            StSelect(unit, listOf("kg" to "Kilograms (kg)", "lb" to "Pounds (lb)"), { unit = it }, label = "Weight unit")
            QuantityStepper(qty, { qty = it })
        }
        "cards" -> Group("Card and alert") {
            StCard(title = "Entries", description = "3 today", action = { StBadge("3", variant = StBadgeVariant.Secondary) }) {
                Text("Oatmeal · 08:10 · 420 kcal", style = MaterialTheme.typography.bodyLarge)
                StSeparator()
                Text("P 12 · C 70 · F 8", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
            }
            StAlert("Heads up", description = "Your goal was updated on another device.", icon = LucideIcons.Info)
            StAlert("Could not save", description = "The server rejected the value.", variant = StAlertVariant.Destructive)
        }
        "tabs" -> Group("Tabs") {
            var tab by remember { mutableStateOf("users") }
            StTabs(tab, listOf("users" to "Users", "invites" to "Invites", "settings" to "Settings"), { tab = it }, Modifier.fillMaxWidth())
            var range by remember { mutableStateOf(7) }
            StToggleGroup(range, listOf(7, 14, 30, 60, 120).map { it to "${it}d" }, { range = it })
            var mode by remember { mutableStateOf("limit") }
            StToggleGroup(mode, listOf("limit" to "Limit", "target" to "Target"), { mode = it })
        }
        "toggles" -> Group("Switch and checkbox") {
            var a by remember { mutableStateOf(true) }
            var b by remember { mutableStateOf(false) }
            var d by remember { mutableStateOf(true) }
            var e by remember { mutableStateOf(false) }
            StSwitchRow("Todos", a, { a = it }, description = "Show the todo list on Today")
            StSwitchRow("Notes", b, { b = it })
            StSwitchRow("Body fat (disabled)", false, {}, enabled = false)
            StCheckboxRow("Add to saved foods", d, { d = it })
            StCheckboxRow("I accept the terms", e, { e = it })
        }
        "indicators" -> Group("Badge, progress, skeleton, separator") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (v in StBadgeVariant.entries) StBadge(v.name, variant = v)
                StBadge("Read-only", variant = StBadgeVariant.Outline)
            }
            StProgress(0.62f)
            StSkeleton(Modifier.fillMaxWidth().height(16.dp))
            StSkeleton(Modifier.fillMaxWidth(0.6f).height(16.dp))
            StSeparator()
        }
        "status" -> Group("Status: ring, bars, day dots") {
            Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                StatusRing(1240, 2000, Status.Success, "Success")
                StatusRing(2100, 2000, Status.Warning, "Warning")
                StatusRing(2400, 2000, Status.Danger, "Danger")
                StatusRing(900, null, Status.None, "No goal")
            }
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { StatusRing(1240, 2000, Status.Success, "kcal", size = 112.dp) }
            MacroBar("Protein", 92, 120, Status.Success)
            MacroBar("Carbs", 260, 250, Status.Warning)
            MacroBar("Fat", 95, 70, Status.Danger)
            MacroBar("Fiber", 12, null, Status.None)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Bottom) {
                for (s in DotStatus.entries) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        DayDot(s, selected = s == DotStatus.Under, today = s == DotStatus.Over)
                        Text(s.name, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                    }
                }
            }
        }
        "chart" -> Group("Line chart") {
            val actual = listOf(0f to 80.2f, 1f to 79.8f, 2f to 79.9f, 3f to 79.1f, 4f to 78.7f, 5f to 78.9f, 6f to 78.2f)
            val plan = (0..10).map { it.toFloat() to 80.2f - it * 0.35f }
            val target = listOf(0f to 76.5f, 10f to 76.5f)
            LineChart(
                listOf(
                    ChartSeries("Actual", actual, c.chart[0], LineDash.Solid),
                    ChartSeries("Plan", plan, c.chart[1], LineDash.Dashed),
                    ChartSeries("Target", target, c.chart[2], LineDash.Dotted),
                ),
                markers = listOf(6f), yLabel = { "%.1f".format(java.util.Locale.ROOT, it) },
            )
        }
        "patterns" -> Group("Page header and empty state") {
            StCard(contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp)) {
                PageHeader("Today", statusBarInset = false, actions = {
                    StIconButton(LucideIcons.ChevronLeft, "Previous day", {})
                    Text("Sat, Dec 6", style = MaterialTheme.typography.labelLarge)
                    StIconButton(LucideIcons.ChevronRight, "Next day", {})
                })
                EmptyState(LucideIcons.Inbox, "No entries yet", body = "Add what you ate and it shows up here.", action = {
                    StButton("Add food", {}, icon = LucideIcons.Plus)
                })
            }
        }
        "error" -> Group("Error state") {
            ErrorState(onRetry = {}, detail = "HTTP 503: upstream unavailable")
            ErrorState(onRetry = {}, offline = true)
        }
        "skeleton" -> Group("Page skeletons") {
            PageSkeleton(PageSkeletonVariant.Dashboard)
            PageSkeleton(PageSkeletonVariant.Form)
        }
        "icons" -> Group("Logo and Lucide icons") {
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Logo(size = 48.dp)
                Logo(size = 32.dp)
                Text("Schautrack", style = MaterialTheme.typography.titleLarge)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                for ((n, v) in LucideIcons.all) {
                    Column(Modifier.width(64.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(v, contentDescription = n, tint = c.foreground, modifier = Modifier.size(24.dp))
                        Text(n, style = MaterialTheme.typography.bodySmall.copy(fontSize = androidx.compose.ui.unit.TextUnit(9f, androidx.compose.ui.unit.TextUnitType.Sp)), color = c.mutedFg, maxLines = 1)
                    }
                }
            }
        }
        "overlays" -> Group("Sheet, alert dialog, toast") {
            var sheet by remember { mutableStateOf(false) }
            var view by remember { mutableStateOf("manual") }
            var alert by remember { mutableStateOf(false) }
            val toasts = LocalStToastState.current
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StButton("Open sheet", { sheet = true; view = "manual" }, variant = StButtonVariant.Outline)
                StButton("Confirm delete", { alert = true }, variant = StButtonVariant.DestructiveOutline)
                StButton("Show toast", { toasts.show("Entry deleted", "Undo", {}) }, variant = StButtonVariant.Secondary)
            }
            if (sheet) {
                StSheet(
                    onDismissRequest = { sheet = false },
                    title = if (view == "manual") "Add food" else "Saved foods",
                    onBack = if (view == "manual") null else ({ view = "manual" }),
                    footer = { StButton("Track", { sheet = false }, modifier = Modifier.fillMaxWidth()) },
                ) {
                    if (view == "manual") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            StButton("Scan", {}, variant = StButtonVariant.Outline, icon = LucideIcons.ScanBarcode, size = StButtonSize.Sm)
                            StButton("Photo", {}, variant = StButtonVariant.Outline, icon = LucideIcons.Camera, size = StButtonSize.Sm)
                            StButton("Saved", { view = "saved" }, variant = StButtonVariant.Outline, icon = LucideIcons.Star, size = StButtonSize.Sm)
                        }
                        StTextField("", {}, label = "Name", placeholder = "e.g. Banana")
                        StTextField("", {}, label = "Calories", keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                        StButton("Toast with undo", { toasts.show("Saved as quick-add", "Undo", {}) }, variant = StButtonVariant.Ghost)
                    } else {
                        EmptyState(LucideIcons.Star, "No saved foods yet")
                    }
                }
            }
            if (alert) {
                StAlertDialog(
                    title = "Delete this entry?", text = "This cannot be undone.", confirmLabel = "Delete",
                    onConfirm = { alert = false }, onDismissRequest = { alert = false }, destructive = true,
                )
            }
        }
        "login" -> Group("Login card (web /login)") {
            var email by remember { mutableStateOf("") }
            var pw by remember { mutableStateOf("") }
            StCard(contentPadding = androidx.compose.foundation.layout.PaddingValues(24.dp)) {
                Text(stringResource(Res.string.auth__login_title), style = MaterialTheme.typography.headlineSmall.copy(letterSpacing = androidx.compose.ui.unit.TextUnit.Unspecified))
                StTextField(email, { email = it }, label = stringResource(Res.string.auth__login_emaillabel), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email))
                StTextField(pw, { pw = it }, label = stringResource(Res.string.auth__login_passwordlabel), visualTransformation = PasswordVisualTransformation())
                StButton(stringResource(Res.string.auth__login_submit), {}, modifier = Modifier.fillMaxWidth())
                StSeparator()
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(Res.string.auth__login_forgotpassword), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                    Text(stringResource(Res.string.auth__login_createaccount), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                }
            }
        }
    }
}

@Preview(name = "Gallery light", widthDp = 390, heightDp = 2400)
@Composable
private fun GalleryLightPreview() = DesignGallery(GalleryMode.Light)

@Preview(name = "Gallery dark grey", widthDp = 390, heightDp = 2400)
@Composable
private fun GalleryDarkPreview() = DesignGallery(GalleryMode.Dark)
