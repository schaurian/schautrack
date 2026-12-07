package to.schauer.schautrack.ui.addfood

import android.Manifest
import android.content.pm.PackageManager
import android.content.res.Resources
import android.graphics.BitmapFactory
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.QuantityStepper
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StLabel
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.today.DayPickerDialog
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize
import java.io.File
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.UUID

/** Outlives the sheet: an Undo tapped after the sheet closed must still run. */
internal val AddFoodScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

/**
 * The Add food sheet (L2) for [date] (`YYYY-MM-DD`): Manual, Scan, Photo and
 * Saved as one sheet whose body switches (Decided question 6: views replace
 * the body and never stack; Back returns to Manual). The shell shows it for an
 * `AddFoodOverlay`; [onSaved] runs after an entry was created.
 */
@Composable
fun AddFoodSheet(
    apis: Apis,
    me: Me,
    nav: NavState,
    date: String,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
    onSessionExpired: () -> Unit,
) {
    val day = remember(date) { runCatching { LocalDate.parse(date) }.getOrElse { LocalDate.parse(me.server.today) } }
    val vm: AddFoodViewModel = viewModel(key = "add-food-$date") { AddFoodViewModel(apis, me, day) }
    val s by vm.state.collectAsStateWithLifecycle()
    val toasts = LocalStToastState.current
    val res = LocalContext.current.resources

    LaunchedEffect(vm) { vm.onOpen() }
    LaunchedEffect(vm) {
        vm.messages.collect { m ->
            when (m) {
                is AddFoodMessage.Tracked -> {
                    val text = if (m.viaSaved) {
                        res.getQuantityString(R.plurals.dashboard__savedfoods_toasttracked, m.quantity, m.quantity, m.name.orEmpty())
                    } else {
                        res.getString(R.string.dashboard__entries_toasttracked)
                    }
                    val entryId = m.entry.id
                    // Quick-adds carry Undo (as the web's chips do); a typed entry does not.
                    if (m.viaSaved) {
                        toasts.show(text, res.getString(R.string.dashboard__savedfoods_undolabel), onAction = {
                            AddFoodScope.launch {
                                try {
                                    apis.entries.delete(entryId)
                                    onSaved()
                                } catch (_: Exception) {
                                    toasts.show(res.getString(R.string.dashboard__savedfoods_toastundofailed))
                                }
                            }
                        })
                    } else {
                        toasts.show(text)
                    }
                    onSaved()
                    onDismiss()
                }
                is AddFoodMessage.SavedQuickAdd -> toasts.show(res.getString(R.string.dashboard__entries_toastsavedfood, m.name))
                is AddFoodMessage.Failed -> toasts.show(
                    m.detail ?: res.getString(
                        when (m.kind) {
                            FailKind.Track -> R.string.dashboard__entries_toasttrackfailed
                            FailKind.SaveFood -> R.string.dashboard__entries_toastsavefoodfailed
                            FailKind.TrackSaved -> R.string.dashboard__savedfoods_toasttrackfailed
                        },
                    ),
                )
                AddFoodMessage.SessionExpired -> onSessionExpired()
            }
        }
    }

    val title = when (s.view) {
        AddFoodView.Manual -> stringResource(R.string.dashboard__entries_addfood)
        AddFoodView.Scan -> stringResource(R.string.dashboard__addfood_scan)
        AddFoodView.Photo -> stringResource(R.string.dashboard__addfood_photo)
        AddFoodView.Saved -> stringResource(R.string.dashboard__addfood_saved)
    }
    val manual = s.view == AddFoodView.Manual
    StSheet(
        onDismissRequest = onDismiss,
        title = title,
        onBack = if (manual && s.quantityFor == null) null else ({ vm.back() }),
        testTag = "add-food-sheet",
        footer = if (manual) ({ TrackFooter(vm, s) }) else null,
    ) {
        BackHandler(enabled = !manual || s.quantityFor != null) { vm.back() }
        when (s.view) {
            AddFoodView.Manual -> ManualView(vm, s)
            AddFoodView.Scan -> ScanView(vm, s)
            AddFoodView.Photo -> PhotoView(vm, s)
            AddFoodView.Saved -> SavedView(vm, s)
        }
    }
}

// ---- Manual ----

@Composable
private fun ColumnScope.ManualView(vm: AddFoodViewModel, s: AddFoodState) {
    val f = s.form
    MethodsRow(vm)
    QuickAddChips(vm, s)
    // The web's form: Name and Qty side by side, Calories on its own row.
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Bottom) {
        StTextField(
            f.name, { vm.onForm(f.copy(name = it.take(120))) }, Modifier.weight(1f),
            label = stringResource(R.string.dashboard__entries_namefieldlabel),
            placeholder = stringResource(R.string.dashboard__entries_foodnameplaceholder),
            fieldModifier = Modifier.testTag("entry-name"),
        )
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StLabel(stringResource(R.string.dashboard__entries_qtylabel))
            QuantityStepper(
                f.quantity, { vm.onForm(f.copy(quantity = it)) }, max = MAX_QUANTITY,
                decreaseLabel = stringResource(R.string.common__quantitystepper_decrease),
                increaseLabel = stringResource(R.string.common__quantitystepper_increase),
                testTag = "entry-qty",
            )
        }
    }
    if (vm.caloriesEnabled) {
        AmountInput(
            vm, s, key = "calories", label = stringResource(R.string.dashboard__entries_calorieslabel), unit = "kcal",
            value = if (vm.autoCalc) vm.computedCalories(f)?.toString().orEmpty() else f.calories,
            readOnly = vm.autoCalc, tag = "entry-calories", modifier = Modifier.fillMaxWidth(),
        ) { vm.onForm(f.copy(calories = it)) }
    }
    if (vm.enabledMacros.isNotEmpty()) {
        val perRow = if (vm.enabledMacros.size <= 3) vm.enabledMacros.size else 3
        for (row in vm.enabledMacros.chunked(perRow)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (m in row) {
                    AmountInput(
                        vm, s, key = m.key, label = stringResource(macroLabel(m)), unit = "g",
                        value = f.macros[m].orEmpty(), readOnly = false, tag = "entry-${m.key}", modifier = Modifier.weight(1f),
                    ) { vm.onForm(f.copy(macros = f.macros + (m to it))) }
                }
                repeat(perRow - row.size) { Spacer(Modifier.weight(1f)) }
            }
        }
        if (f.qty > 1 && vm.enabledMacros.any { !f.macros[it].isNullOrBlank() }) {
            StHelperText(pluralStringResource(R.plurals.dashboard__entries_qtymacrospreview, f.qty, f.qty))
        }
    }
    s.errors[AddFoodViewModel.COMPUTED]?.let { StHelperText(checkText(it, f.qty, computed = true), isError = true) }
    // The web's row: the date on the left, an outline "Save as quick-add" (Bookmark) on the right.
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        EntryDateField(vm)
        Spacer(Modifier.weight(1f))
        StButton(
            stringResource(R.string.dashboard__entries_saveasquickaddlabel), vm::saveAsFood,
            Modifier.testTag("entry-save-quickadd"), variant = StButtonVariant.Outline,
            enabled = vm.canSaveAsFood(f), loading = s.savingFood, icon = LucideIcons.Bookmark,
        )
    }
}

/**
 * The web's `<Input type="date">`: shows the entry's day and opens the date
 * picker (up to the server's today) on tap.
 */
@Composable
private fun EntryDateField(vm: AddFoodViewModel) {
    val c = LocalStColors.current
    val date by vm.date.collectAsStateWithLifecycle()
    var picking by rememberSaveable { mutableStateOf(false) }
    val label = stringResource(R.string.dashboard__entries_entrydatearialabel)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        StLabel(stringResource(R.string.dashboard__addfood_date))
        StButton(
            onClick = { picking = true },
            variant = StButtonVariant.Outline,
            modifier = Modifier.testTag("entry-date").semantics { contentDescription = "$label ${date}" },
        ) {
            Icon(LucideIcons.CalendarDays, null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
            Text(date.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)), style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"))
        }
    }
    if (picking) {
        DayPickerDialog(
            initial = date, max = vm.today,
            onPick = { d -> picking = false; vm.setDate(d) },
            onDismiss = { picking = false },
        )
    }
}

@Composable
private fun TrackFooter(vm: AddFoodViewModel, s: AddFoodState) {
    val ready = vm.hasInput(s.form)
    StButton(
        stringResource(R.string.dashboard__entries_trackbutton), vm::track,
        Modifier.fillMaxWidth().testTag("entry-save"), size = StButtonSize.Lg, enabled = ready, loading = s.saving,
    )
    if (!ready) {
        StHelperText(stringResource(R.string.dashboard__addfood_trackhint), modifier = Modifier.fillMaxWidth())
    }
}

/** An amount field: expression input, "= n" preview, the web's error wording. */
@Composable
private fun AmountInput(
    vm: AddFoodViewModel,
    s: AddFoodState,
    key: String,
    label: String,
    unit: String,
    value: String,
    readOnly: Boolean,
    tag: String,
    modifier: Modifier,
    onChange: (String) -> Unit,
) {
    val err = s.errors[key]
    val preview = if (err == null && !readOnly) amountPreview(value, s.form.qty, AmountExpression.localeUsesDecimalComma()) else null
    val c = LocalStColors.current
    StTextField(
        value, { if (!readOnly) onChange(it.take(AmountExpression.MAX_LENGTH)) }, modifier,
        label = label, placeholder = "0", isError = err != null, enabled = !readOnly,
        helper = err?.let { checkText(it, s.form.qty, computed = false) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
        trailing = {
            Text(
                if (preview != null) "= $preview" else unit,
                style = MaterialTheme.typography.bodySmall, color = c.mutedFg, maxLines = 1,
                modifier = Modifier.testTag("$tag-preview"),
            )
        },
        fieldModifier = Modifier.testTag(tag),
    )
}

@Composable
internal fun checkText(err: FieldCheck, qty: Int, computed: Boolean): String = when {
    computed && err is FieldCheck.Range -> if (qty > 1) {
        stringResource(R.string.dashboard__entries_fieldcomputedrangeqty, qty, err.max)
    } else {
        stringResource(R.string.dashboard__entries_fieldcomputedrange, err.max)
    }
    err is FieldCheck.Range -> if (qty > 1) {
        stringResource(R.string.dashboard__entries_fieldrangeqty, qty, err.min, err.max)
    } else {
        stringResource(R.string.dashboard__entries_fieldrange, err.min, err.max)
    }
    err is FieldCheck.Ambiguous -> if (err.whole != null) {
        stringResource(R.string.dashboard__entries_fieldambiguous, err.whole, err.decimal)
    } else {
        stringResource(R.string.dashboard__entries_fieldambiguousdecimal, err.decimal)
    }
    else -> stringResource(R.string.dashboard__entries_fieldinvalid)
}

fun macroLabel(m: Metric): Int = when (m) {
    Metric.Protein -> R.string.common__macros_protein
    Metric.Carbs -> R.string.common__macros_carbs
    Metric.Fat -> R.string.common__macros_fat
    Metric.Fiber -> R.string.common__macros_fiber
    Metric.Sugar -> R.string.common__macros_sugar
    Metric.Calories -> R.string.dashboard__entries_calorieslabel
}

/** The web's methods row: equal tiles, icon over label (Scan barcode, Photo, Saved foods). */
@Composable
private fun MethodsRow(vm: AddFoodViewModel) {
    val label = stringResource(R.string.dashboard__addfood_methods)
    Row(
        Modifier.fillMaxWidth().semantics { contentDescription = label },
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (vm.barcodeAvailable) {
            MethodTile(stringResource(R.string.dashboard__addfood_scan), LucideIcons.ScanBarcode, "add-food-scan") { vm.show(AddFoodView.Scan) }
        }
        if (vm.aiAvailable) {
            MethodTile(stringResource(R.string.dashboard__addfood_photo), LucideIcons.Camera, "add-food-photo") { vm.show(AddFoodView.Photo) }
        }
        MethodTile(stringResource(R.string.dashboard__addfood_saved), LucideIcons.Star, "add-food-saved") { vm.show(AddFoodView.Saved) }
    }
}

@Composable
private fun RowScope.MethodTile(text: String, icon: androidx.compose.ui.graphics.vector.ImageVector, tag: String, onClick: () -> Unit) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.md)
    Column(
        Modifier.weight(1f).heightIn(min = 64.dp).clip(shape).border(1.dp, c.border, shape)
            .clickable(role = androidx.compose.ui.semantics.Role.Button, onClick = onClick).padding(8.dp).testTag(tag),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterVertically),
    ) {
        Icon(icon, null, tint = c.foreground, modifier = Modifier.size(18.dp))
        Text(text, style = MaterialTheme.typography.bodySmall, color = c.foreground, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    }
}

/** The first 8 of my saved foods as chips: tap logs one, long press picks a quantity. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun QuickAddChips(vm: AddFoodViewModel, s: AddFoodState) {
    // The web's mobile cut: six of your chips, then "+ more" / "− less".
    var expanded by rememberSaveable { mutableStateOf(false) }
    val own = if (expanded) s.own else s.own.take(QUICK_ADD_CHIPS)
    val shared = s.saved.filter { it.ownerId != null }
    if (own.isEmpty() && shared.isEmpty()) return
    val c = LocalStColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        StLabel(stringResource(R.string.dashboard__savedfoods_sectiontitle))
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (food in own) {
                val shape = RoundedCornerShape(StRadius.fab)
                val hint = stringResource(R.string.dashboard__savedfoods_chiptooltipbase, food.name)
                Row(
                    Modifier.heightIn(min = StSize.control).clip(shape).border(1.dp, c.border, shape)
                        .background(if (s.quantityFor?.id == food.id) c.accent else c.background, shape)
                        .combinedClickable(
                            enabled = s.tracking == null,
                            onClick = { vm.trackSaved(food, null) },
                            onLongClick = { vm.openQuantity(food) },
                        )
                        .semantics { contentDescription = hint }
                        .testTag("quickadd-chip-${food.id}")
                        .padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    food.emoji?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                    Text(food.name, style = MaterialTheme.typography.labelLarge, color = c.foreground, maxLines = 1)
                    food.calories?.let { Text("$it", style = MaterialTheme.typography.bodySmall, color = c.mutedFg) }
                }
            }
            if (s.own.size > QUICK_ADD_CHIPS) {
                val shape = RoundedCornerShape(StRadius.fab)
                Box(
                    Modifier.heightIn(min = StSize.control).clip(shape)
                        .border(1.dp, c.border, shape)
                        .clickable { expanded = !expanded }
                        .semantics { stateDescription = if (expanded) "expanded" else "collapsed" }
                        .testTag("quickadd-more")
                        .padding(horizontal = 12.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        stringResource(if (expanded) R.string.dashboard__savedfoods_lessbutton else R.string.dashboard__savedfoods_morebutton),
                        style = MaterialTheme.typography.labelLarge, color = c.mutedFg, maxLines = 1,
                    )
                }
            }
        }
        if (shared.isNotEmpty()) {
            StHelperText(stringResource(R.string.dashboard__savedfoods_sharedheading))
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (g in shared) for (food in g.foods) {
                    val shape = RoundedCornerShape(StRadius.fab)
                    val label = stringResource(R.string.dashboard__savedfoods_chipsharedarialabel, food.name, g.ownerName.orEmpty())
                    Row(
                        Modifier.heightIn(min = StSize.control).clip(shape).border(1.dp, c.border, shape)
                            .combinedClickable(
                                enabled = s.tracking == null,
                                onClick = { vm.trackSaved(food, g.ownerId) },
                                onLongClick = { vm.openQuantity(food, g.ownerId) },
                            )
                            .semantics { contentDescription = label }
                            .testTag("quickadd-shared-${food.id}")
                            .padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        food.emoji?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                        Text(food.name, style = MaterialTheme.typography.labelLarge, color = c.foreground, maxLines = 1)
                        Text(g.ownerName.orEmpty().substringBefore('@'), style = MaterialTheme.typography.bodySmall, color = c.mutedFg, maxLines = 1)
                    }
                }
            }
        }
        s.quantityFor?.let { food ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                QuantityStepper(
                    s.chipQuantity, vm::setChipQuantity, max = MAX_QUANTITY,
                    decreaseLabel = stringResource(R.string.common__quantitystepper_decrease),
                    increaseLabel = stringResource(R.string.common__quantitystepper_increase),
                    testTag = "quickadd-qty",
                )
                val q = s.chipQuantity.toIntOrNull()?.coerceIn(1, 99) ?: 1
                StButton(
                    pluralStringResource(R.plurals.dashboard__savedfoods_logquantitybutton, q, q),
                    { vm.trackSaved(food, s.quantityOwner, q) }, Modifier.testTag("quickadd-log"), loading = s.tracking == food.id,
                )
            }
        }
    }
}

/** Your quick-add chips shown before "+ more" (the web's MOBILE_CHIPS). */
private const val QUICK_ADD_CHIPS = 6

// ---- Photo ----

@Composable
private fun ColumnScope.PhotoView(vm: AddFoodViewModel, s: AddFoodState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf<Uri?>(null) }
    var cameraError by remember { mutableStateOf(false) }
    val c = LocalStColors.current

    fun send(uri: Uri) {
        scope.launch {
            val data = withContext(Dispatchers.Default) { runCatching { ImageEncoder.toDataUri(context, uri) }.getOrNull() }
            vm.setPhoto(data)
        }
    }
    val take = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok -> pending?.takeIf { ok }?.let(::send) }
    fun launchCamera() {
        val dir = File(context.cacheDir, "photos").apply { mkdirs() }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", File(dir, "food-${System.currentTimeMillis()}.jpg"))
        pending = uri
        runCatching { take.launch(uri) }.onFailure { cameraError = true }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else cameraError = true
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri -> uri?.let(::send) }

    val usage = s.ai
    // "used / limit"; a limit of 0 means this account has no key to estimate with, which the alert below says.
    if (usage.dailyLimit != null && usage.dailyLimit > 0) {
        Text(
            "${usage.usedToday} / ${usage.dailyLimit}",
            style = MaterialTheme.typography.bodySmall, color = c.mutedFg, modifier = Modifier.testTag("ai-usage"),
        )
    }
    if (s.aiBlocked) {
        StAlert(stringResource(R.string.dashboard__entries_ailimitreachedtitle), Modifier.testTag("ai-limit"), variant = StAlertVariant.Destructive)
    }
    if (cameraError) StAlert(stringResource(R.string.dashboard__aiphoto_errorcameraaccess), variant = StAlertVariant.Destructive)

    val preview = remember(s.photo) { s.photo?.let(::decodeDataUri) }
    val canPick = !s.aiBlocked && !s.estimating
    Box(
        Modifier.fillMaxWidth().aspectRatio(4f / 3f).clip(RoundedCornerShape(StRadius.lg)).background(c.muted)
            .clickable(enabled = canPick, role = Role.Button) { pick.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }
            .testTag("photo-gallery"),
        contentAlignment = Alignment.Center,
    ) {
        if (preview != null) {
            Image(
                preview.asImageBitmap(), stringResource(R.string.dashboard__aiphoto_foodpreviewalt),
                Modifier.fillMaxWidth().aspectRatio(4f / 3f), contentScale = ContentScale.Crop,
            )
        } else {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(LucideIcons.Camera, null, tint = c.mutedFg, modifier = Modifier.size(32.dp))
                Text(stringResource(R.string.dashboard__aiphoto_selectimagetext), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            }
        }
    }
    StButton(
        if (preview != null) stringResource(R.string.dashboard__aiphoto_retakebutton) else stringResource(R.string.dashboard__aiphoto_capturephotoarialabel),
        {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) launchCamera()
            else permission.launch(Manifest.permission.CAMERA)
        },
        Modifier.fillMaxWidth().testTag("photo-camera"), variant = StButtonVariant.Outline, enabled = canPick, icon = LucideIcons.Camera,
    )
    StTextField(
        s.photoContext, vm::setPhotoContext, placeholder = stringResource(R.string.dashboard__aiphoto_contextplaceholder),
        enabled = !s.estimating, fieldModifier = Modifier.testTag("photo-context"),
    )
    when (s.photoError) {
        PhotoError.Process -> StAlert(stringResource(R.string.dashboard__aiphoto_errorprocessimage), variant = StAlertVariant.Destructive)
        PhotoError.Estimation -> StAlert(stringResource(R.string.dashboard__aiphoto_errorestimationfailedretry), variant = StAlertVariant.Destructive)
        null -> Unit
    }
    if (s.estimating) StHelperText(stringResource(R.string.dashboard__aiphoto_analyzingtext))
    StButton(
        if (s.photoError == PhotoError.Estimation) stringResource(R.string.dashboard__aiphoto_retrybutton) else stringResource(R.string.dashboard__aiphoto_estimatebutton),
        vm::estimate, Modifier.fillMaxWidth().testTag("photo-estimate"),
        enabled = s.photo != null && !s.aiBlocked, loading = s.estimating,
    )
}

private fun decodeDataUri(uri: String): android.graphics.Bitmap? = runCatching {
    val bytes = Base64.decode(uri.substringAfter(","), Base64.DEFAULT)
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
}.getOrNull()

// ---- Scan ----

@Composable
private fun ColumnScope.ScanView(vm: AddFoodViewModel, s: AddFoodState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val c = LocalStColors.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var denied by remember { mutableStateOf(false) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        denied = !ok
    }
    LaunchedEffect(Unit) { if (!granted) permission.launch(Manifest.permission.CAMERA) }
    val upload = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val code = withContext(Dispatchers.Default) {
                runCatching {
                    val bmp = ImageEncoder.decode(context, uri, maxEdge = 1600)
                    BarcodeDecoding.decode(ImageEncoder.luminance(bmp), bmp.width, bmp.height)
                }.getOrNull()
            }
            vm.onImageCode(code)
        }
    }

    val phase = s.barcode
    if (phase is BarcodePhase.Failed && phase.error == BarcodeError.Camera || denied) {
        StAlert(stringResource(R.string.dashboard__barcodescan_cameranotavailable), variant = StAlertVariant.Destructive)
    }
    when (phase) {
        is BarcodePhase.Found -> BarcodeResult(vm, phase)
        else -> {
            Box(
                Modifier.fillMaxWidth().aspectRatio(4f / 3f).clip(RoundedCornerShape(StRadius.lg)).background(c.muted).testTag("scan-camera"),
                contentAlignment = Alignment.Center,
            ) {
                if (granted && phase is BarcodePhase.Idle) {
                    BarcodeCamera(vm::onFrameCode, vm::cameraFailed, Modifier.fillMaxWidth().aspectRatio(4f / 3f))
                } else if (phase is BarcodePhase.LookingUp) {
                    Text(
                        stringResource(R.string.dashboard__barcodescan_lookinguptext, phase.code),
                        style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, modifier = Modifier.testTag("scan-looking-up"),
                    )
                } else {
                    Icon(LucideIcons.ScanBarcode, null, tint = c.mutedFg, modifier = Modifier.size(32.dp))
                }
            }
            if (phase is BarcodePhase.Failed && phase.error != BarcodeError.Camera) {
                val msg = when (phase.error) {
                    BarcodeError.Invalid -> stringResource(R.string.dashboard__barcodescan_errorinvalidbarcode)
                    BarcodeError.NotFound -> if (phase.note == AddFoodViewModel.NO_CODE_IN_IMAGE) {
                        stringResource(R.string.dashboard__barcodescan_errornobarcodeinimage)
                    } else {
                        stringResource(R.string.dashboard__barcodescan_errorproductnotfound)
                    }
                    BarcodeError.NoCalories -> phase.note ?: stringResource(R.string.dashboard__barcodescan_errornocaloriedata)
                    else -> stringResource(R.string.dashboard__barcodescan_errorlookupfailed)
                }
                StAlert(msg, Modifier.testTag("scan-error"), variant = StAlertVariant.Destructive)
                StButton(stringResource(R.string.dashboard__barcodescan_tryagainbutton), vm::scanAnother, Modifier.fillMaxWidth(), variant = StButtonVariant.Outline)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Bottom) {
                StTextField(
                    s.manualCode, vm::setManualCode, Modifier.weight(1f),
                    label = stringResource(R.string.dashboard__barcodescan_manualtab),
                    placeholder = stringResource(R.string.dashboard__barcodescan_enterbarcodeplaceholder),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    fieldModifier = Modifier.testTag("scan-code"),
                )
                StButton(
                    stringResource(R.string.dashboard__barcodescan_lookupbutton), vm::lookupManual,
                    Modifier.testTag("scan-lookup"), loading = phase is BarcodePhase.LookingUp,
                )
            }
            StButton(
                stringResource(R.string.dashboard__barcodescan_uploadphototext),
                { upload.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
                Modifier.fillMaxWidth(), variant = StButtonVariant.Outline, icon = LucideIcons.Upload,
            )
        }
    }
    Text(
        stringResource(R.string.dashboard__barcodescan_attributionprefix) + " " + stringResource(R.string.dashboard__barcodescan_attributionlinktext),
        style = MaterialTheme.typography.bodySmall, color = c.mutedFg, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun BarcodeResult(vm: AddFoodViewModel, p: BarcodePhase.Found) {
    val c = LocalStColors.current
    val scaled = vm.scaled(p)
    Column(Modifier.fillMaxWidth().testTag("scan-result"), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        p.food.name?.let { Text(it, style = MaterialTheme.typography.titleMedium, color = c.foreground, textAlign = TextAlign.Center) }
        val per100 = stringResource(R.string.dashboard__barcodescan_calper100g, AddFoodViewModel.formatGrams(p.food.caloriesPer100g ?: 0.0))
        val serving = p.food.servingSize?.let { stringResource(R.string.dashboard__barcodescan_servingsizesuffix, it) }.orEmpty()
        Text(per100 + serving, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        StTextField(
            p.grams, vm::setGrams, Modifier.weight(1f), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            trailing = { Text("g", style = MaterialTheme.typography.bodySmall, color = c.mutedFg) },
            fieldModifier = Modifier.testTag("scan-grams"),
        )
        val sq = p.food.servingQuantity
        if (sq != null && sq != 100.0) {
            StButton(p.food.servingSize ?: "${AddFoodViewModel.formatGrams(sq)}g", { vm.setGrams(AddFoodViewModel.formatGrams(sq)) }, variant = StButtonVariant.Outline, size = StButtonSize.Sm)
        }
        StButton("100g", { vm.setGrams("100") }, variant = StButtonVariant.Outline, size = StButtonSize.Sm)
    }
    if (scaled != null) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(R.string.dashboard__barcodescan_kcalvalue, scaled.first),
                style = MaterialTheme.typography.headlineSmall, color = c.foreground, modifier = Modifier.testTag("scan-kcal"),
            )
            if (scaled.second.isNotEmpty()) {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    for ((m, v) in scaled.second) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("${v}g", style = MaterialTheme.typography.labelLarge, color = c.foreground)
                            Text(stringResource(macroLabel(m)), style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
                        }
                    }
                }
            }
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally)) {
        StButton(stringResource(R.string.dashboard__barcodescan_addentrybutton), vm::useBarcodeResult, Modifier.testTag("scan-add"), enabled = scaled != null)
        StButton(stringResource(R.string.dashboard__barcodescan_scananotherbutton), vm::scanAnother, variant = StButtonVariant.Ghost)
    }
}

// ---- Saved ----

@Composable
private fun ColumnScope.SavedView(vm: AddFoodViewModel, s: AddFoodState) {
    val c = LocalStColors.current
    StTextField(
        s.search, vm::setSearch, placeholder = stringResource(R.string.dashboard__savedfoods_searchplaceholder),
        leading = { Icon(LucideIcons.Search, null, tint = c.mutedFg, modifier = Modifier.size(16.dp)) },
        fieldModifier = Modifier.testTag("saved-search"),
    )
    when {
        s.savedLoading && s.saved.isEmpty() -> PageSkeleton(PageSkeletonVariant.List)
        s.savedFailed -> ErrorState(onRetry = vm::loadSaved)
        else -> {
            val q = s.search.trim().lowercase()
            val groups = s.saved.map { g -> g.copy(foods = g.foods.filter { q.isEmpty() || it.name.lowercase().contains(q) }) }
            val total = groups.sumOf { it.foods.size }
            if (total == 0) {
                EmptyState(
                    LucideIcons.Star,
                    if (q.isNotEmpty()) stringResource(R.string.dashboard__savedfoods_nomatches) else stringResource(R.string.dashboard__savedfoods_emptystate),
                    Modifier.testTag("saved-empty"),
                )
                return
            }
            var sharedHeading = false
            for (g in groups) {
                if (g.foods.isEmpty()) continue
                if (g.ownerId != null && !sharedHeading) {
                    sharedHeading = true
                    StLabel(stringResource(R.string.dashboard__savedfoods_sharedheading))
                }
                if (g.ownerId != null) Text(g.ownerName.orEmpty(), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                Column(Modifier.testTag("saved-group-${g.ownerId ?: "me"}"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (food in g.foods) SavedRow(vm, s, food, g)
                }
            }
        }
    }
}

@Composable
private fun SavedRow(vm: AddFoodViewModel, s: AddFoodState, food: SavedFood, g: SavedGroup) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.lg)
    val label = if (g.ownerName != null) stringResource(R.string.dashboard__savedfoods_chipsharedarialabel, food.name, g.ownerName)
    else stringResource(R.string.dashboard__savedfoods_chiptooltipbase, food.name)
    Row(
        Modifier.fillMaxWidth().heightIn(min = StSize.controlLg).clip(shape).border(1.dp, c.border, shape)
            .combinedClickableCompat(enabled = s.tracking == null) { vm.trackSaved(food, g.ownerId) }
            .semantics { contentDescription = label }
            .testTag("saved-food-${food.id}")
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        food.emoji?.let { Text(it, style = MaterialTheme.typography.bodyLarge) }
        Column(Modifier.weight(1f)) {
            Text(food.name, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold), color = c.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val summary = savedSummary(food, vm.caloriesEnabled, vm.enabledMacros)
            if (summary.isNotEmpty()) Text(summary, style = MaterialTheme.typography.bodySmall, color = c.mutedFg, maxLines = 1)
        }
        if (s.tracking == food.id) {
            androidx.compose.material3.CircularProgressIndicator(Modifier.size(16.dp), color = c.foreground, strokeWidth = 2.dp)
        } else {
            Icon(LucideIcons.Plus, null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
private fun Modifier.combinedClickableCompat(enabled: Boolean, onClick: () -> Unit): Modifier =
    combinedClickable(enabled = enabled, onClick = onClick)

/** "320 kcal · P 20 · C 30": the values the account tracks. */
@Composable
fun savedSummary(food: SavedFood, caloriesEnabled: Boolean, macros: List<Metric>): String {
    val parts = mutableListOf<String>()
    if (caloriesEnabled) food.calories?.let { parts += "$it kcal" }
    for (m in macros) {
        val v = when (m) {
            Metric.Protein -> food.macros.protein
            Metric.Carbs -> food.macros.carbs
            Metric.Fat -> food.macros.fat
            Metric.Fiber -> food.macros.fiber
            Metric.Sugar -> food.macros.sugar
            Metric.Calories -> null
        }
        v?.let { parts += "${stringResource(macroLabel(m))} ${it}g" }
    }
    return parts.joinToString(" · ")
}

// ---- Save as food (called by L1's entry menu) ----

/**
 * "Save as food" from Today's entry menu (L1 calls it, L2 implements it):
 * saves [entry] as a saved food and shows "Saved "x" as quick-add" in
 * [toasts], with an action that runs [onView]. The web has no "View" key, so
 * the action reads "Manage" (the web's saved-foods manager button).
 * Pass [resources] for the wording (`LocalContext.current.resources`, or use
 * [rememberSaveEntryAsFood]); without them the toast shows the food's name.
 */
suspend fun saveEntryAsFood(
    apis: Apis,
    entry: Entry,
    toasts: StToastState,
    onView: () -> Unit,
    resources: Resources? = null,
): SavedFood? = try {
    val food = apis.entries.saveAsFood(entry.id, UUID.randomUUID().toString())
    toasts.show(
        resources?.getString(R.string.dashboard__entries_toastsavedasquickadd, food.name) ?: food.name,
        resources?.getString(R.string.dashboard__savedfoods_managebutton),
        onView.takeIf { resources != null },
    )
    food
} catch (e: kotlinx.coroutines.CancellationException) {
    throw e
} catch (e: Exception) {
    resources?.let { toasts.show((e as? to.schauer.schautrack.data.ApiException)?.message ?: it.getString(R.string.dashboard__entries_toastsavefoodfailed)) }
    null
}

/** [saveEntryAsFood] bound to this composition's toasts and wording. */
@Composable
fun rememberSaveEntryAsFood(apis: Apis, onView: () -> Unit): suspend (Entry) -> SavedFood? {
    val toasts = LocalStToastState.current
    val res = LocalContext.current.resources
    return remember(apis, toasts, res, onView) { { entry -> saveEntryAsFood(apis, entry, toasts, onView, res) } }
}
