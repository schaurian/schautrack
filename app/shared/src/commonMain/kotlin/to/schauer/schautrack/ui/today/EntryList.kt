package to.schauer.schautrack.ui.today

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.addfood.AmountExpression
import to.schauer.schautrack.ui.addfood.FieldCheck
import to.schauer.schautrack.ui.addfood.amountPreview
import to.schauer.schautrack.ui.addfood.checkText
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.icon
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/** Lucide `utensils-crossed` (ISC), the web's empty-day icon. */
private val UtensilsCrossed: ImageVector by lazy {
    icon(
        "utensils-crossed",
        "m16 2-2.3 2.3a3 3 0 0 0 0 4.2l1.8 1.8a3 3 0 0 0 4.2 0L22 8",
        "M15 15 3.3 3.3a4.2 4.2 0 0 0 0 6l7.3 7.3c.7.7 2 .7 2.8 0L15 15Zm0 0 7 7",
        "m2.1 21.8 6.4-6.3",
        "m19 5-7 7",
    )
}

/**
 * The Entries card: "Entries n" with "date — whose", then one row per entry
 * (name, time, kcal, actions menu) with a line of every shown macro, or the empty state.
 * Write controls exist only on your own day.
 */
@Composable
fun EntriesCard(
    s: TodayState,
    viewName: String,
    onAdd: () -> Unit,
    onDelete: (Entry) -> Unit,
    onUpdate: (Entry, String, Int?, Map<Metric, Int?>) -> Unit,
    onSaveAsFood: (Entry) -> Unit,
) {
    val c = LocalStColors.current
    // The entry being edited, and the field to focus: a tapped macro, or null for the name.
    var editing by remember { mutableStateOf<Pair<Entry, Metric?>?>(null) }
    StCard(Modifier.testTag("entries-card")) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(Res.string.dashboard__dashboard_entriessectiontitle), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
            if (s.entries.isNotEmpty()) {
                Text(s.entries.size.toString(), style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"), color = c.mutedFg)
            }
            Text(
                stringResource(Res.string.dashboard__dashboard_entriesdateandlabel, formatDayShort(s.selected), viewName),
                Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = androidx.compose.ui.text.style.TextAlign.End,
            )
        }
        if (s.entriesLoaded && s.entries.isEmpty()) {
            if (s.canEdit) {
                EmptyState(
                    UtensilsCrossed, stringResource(Res.string.dashboard__emptyday_title),
                    body = stringResource(Res.string.dashboard__emptyday_body),
                    action = { StButton(stringResource(Res.string.dashboard__emptyday_action), onAdd, icon = LucideIcons.Plus, modifier = Modifier.testTag("empty-add")) },
                )
            } else {
                Text(
                    stringResource(Res.string.dashboard__emptyday_friend, viewName),
                    Modifier.fillMaxWidth().padding(vertical = 24.dp).testTag("empty-friend"),
                    style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                )
            }
        } else {
            Column {
                s.entries.forEachIndexed { i, e ->
                    if (i > 0) RowDivider()
                    EntryRow(e, s, onEdit = { field -> editing = e to field }, onDelete = { onDelete(e) }, onSaveAsFood = { onSaveAsFood(e) })
                }
            }
        }
    }
    editing?.let { (e, field) ->
        EntryEditSheet(e, s, field, onDismiss = { editing = null }, onSave = { name, kcal, macros ->
            onUpdate(e, name, kcal, macros)
            editing = null
        })
    }
}

@Composable
private fun EntryRow(e: Entry, s: TodayState, onEdit: (Metric?) -> Unit, onDelete: () -> Unit, onSaveAsFood: () -> Unit) {
    val c = LocalStColors.current
    // Every macro the viewer tracks (or the friend shares), filled or not: a missing
    // value is a faint "–", and tapping it is how it gets filled in (the web's row).
    val macros = Metric.macros.filter(s::entryMacroShown).map { m -> m to macroValue(e, m) }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp).testTag("entry-row-${e.id}")) {
        Row(Modifier.heightIn(min = 44.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val nameMod = if (s.canEdit) Modifier.clickable(onClick = { onEdit(null) }) else Modifier
            Text(
                e.name?.takeIf { it.isNotBlank() } ?: stringResource(Res.string.dashboard__entryrow_untitled),
                nameMod.weight(1f).padding(vertical = 4.dp).testTag("entry-row-name"),
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = if (e.name.isNullOrBlank()) c.mutedFg else c.cardFg,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            if (e.localTime.isNotEmpty()) {
                Text(e.localTime, style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"), color = c.mutedFg, modifier = Modifier.testTag("entry-time"))
            }
            if (s.caloriesEnabled) {
                Text(
                    buildAnnotatedString {
                        withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(entryKcalText(e.calories)) }
                        withStyle(SpanStyle(color = c.mutedFg, fontSize = MaterialTheme.typography.bodySmall.fontSize)) { append(" kcal") }
                    },
                    style = MaterialTheme.typography.bodyLarge.copy(fontFeatureSettings = "tnum"), color = c.cardFg,
                    // Tapping the kcal edits it, as on the web: the sheet opens on Calories.
                    modifier = (
                        if (s.canEdit) {
                            Modifier.heightIn(min = StSize.controlLg).clip(RoundedCornerShape(StRadius.md))
                                .clickable(onClickLabel = stringResource(Res.string.common__ui_edit), role = Role.Button) { onEdit(Metric.Calories) }
                                .wrapContentHeight().padding(horizontal = 4.dp)
                        } else Modifier
                    ).testTag("entry-kcal"),
                )
            }
            if (s.canEdit) EntryMenu(e, onDelete, onSaveAsFood)
        }
        if (macros.isNotEmpty()) {
            // Body-size chips (bodyLarge, as the name), each its own 48dp target that
            // opens the edit sheet on that macro. Wider than the row, they wrap whole.
            FlowRow(
                Modifier.padding(top = 4.dp).testTag("entry-macros"),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                macros.forEach { (m, v) -> EntryMacro(e, m, v, s.canEdit) { onEdit(m) } }
            }
        }
    }
}

private val MacroPadX = 12.dp

/** The web's macro letters on the entry row, in the UI language (de "KH", pl "W"). */
@Composable
private fun macroShort(m: Metric): String = when (m) {
    Metric.Protein -> stringResource(Res.string.common__macros_short_protein)
    Metric.Carbs -> stringResource(Res.string.common__macros_short_carbs)
    Metric.Fat -> stringResource(Res.string.common__macros_short_fat)
    Metric.Fiber -> stringResource(Res.string.common__macros_short_fiber)
    Metric.Sugar -> stringResource(Res.string.common__macros_short_sugar)
    Metric.Calories -> "kcal"
}

@Composable
private fun EntryMacro(e: Entry, m: Metric, v: Int?, canEdit: Boolean, onEdit: () -> Unit) {
    val c = LocalStColors.current
    val label = macroLabel(m)
    val shape = CircleShape
    val tap = if (canEdit) {
        Modifier.clip(shape).clickable(onClickLabel = stringResource(Res.string.common__ui_edit), role = Role.Button, onClick = onEdit)
    } else Modifier
    Row(
        Modifier.heightIn(min = StSize.controlLg).widthIn(min = StSize.controlLg).clip(shape).background(c.muted).then(tap)
            .semantics(mergeDescendants = true) { contentDescription = "$label ${v ?: "–"}" }
            .padding(horizontal = MacroPadX)
            .testTag("entry-macro-${e.id}-${m.key}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
    ) {
        val style = MaterialTheme.typography.bodyLarge.copy(fontFeatureSettings = "tnum")
        Text(macroShort(m), style = style.copy(fontWeight = FontWeight.SemiBold), color = c.macro.of(m.key) ?: c.mutedFg)
        Text(v?.toString() ?: "–", style = style, color = if (v != null) c.cardFg else c.mutedFg)
    }
}

@Composable
private fun EntryMenu(e: Entry, onDelete: () -> Unit, onSaveAsFood: () -> Unit) {
    val c = LocalStColors.current
    var open by remember { mutableStateOf(false) }
    Box {
        StIconButton(LucideIcons.Ellipsis, stringResource(Res.string.dashboard__entryrow_actions), { open = true }, Modifier.testTag("entry-actions-${e.id}"))
        DropdownMenu(
            expanded = open, onDismissRequest = { open = false },
            containerColor = c.popover, shape = RoundedCornerShape(StRadius.md),
            border = androidx.compose.foundation.BorderStroke(1.dp, c.border), tonalElevation = 0.dp,
        ) {
            MenuItem(stringResource(Res.string.dashboard__entries_saveasquickaddlabel), LucideIcons.Star, "save-food-${e.id}") { open = false; onSaveAsFood() }
            MenuItem(stringResource(Res.string.dashboard__entries_deleteentryarialabel), LucideIcons.Trash, "delete-entry-${e.id}") { open = false; onDelete() }
        }
    }
}

@Composable
private fun MenuItem(text: String, icon: ImageVector, tag: String, onClick: () -> Unit) {
    val c = LocalStColors.current
    DropdownMenuItem(
        text = { Text(text, style = MaterialTheme.typography.bodyMedium, color = c.popoverFg) },
        leadingIcon = { Icon(icon, null, tint = c.popoverFg, modifier = Modifier.size(16.dp)) },
        onClick = onClick,
        modifier = Modifier.testTag(tag),
    )
}

private fun macroValue(e: Entry, m: Metric): Int? = when (m) {
    Metric.Protein -> e.macros.protein
    Metric.Carbs -> e.macros.carbs
    Metric.Fat -> e.macros.fat
    Metric.Fiber -> e.macros.fiber
    Metric.Sugar -> e.macros.sugar
    Metric.Calories -> e.calories
}

/**
 * Edit an entry: name, calories (under auto-calc only while the entry has no
 * protein, carbs or fat: [entryCaloriesEditable]) and each enabled macro. Only
 * changed fields are sent.
 */
@Composable
private fun EntryEditSheet(e: Entry, s: TodayState, focus: Metric?, onDismiss: () -> Unit, onSave: (String, Int?, Map<Metric, Int?>) -> Unit) {
    var name by rememberSaveable(e.id) { mutableStateOf(e.name.orEmpty()) }
    var kcal by rememberSaveable(e.id) { mutableStateOf(e.calories.toString()) }
    val macroText = remember(e.id) { s.enabledMacros.associateWith { m -> mutableStateOf(macroValue(e, m)?.toString().orEmpty()) } }
    val focusField = remember { FocusRequester() }
    val decimalComma = AmountExpression.localeUsesDecimalComma()
    val macroInput = macroText.mapValues { it.value.value }
    val editCalories = entryCaloriesEditable(e, s.caloriesEnabled, s.me.features.autoCalcCalories, macroInput, decimalComma)
    val (values, errors) = checkEntryEdit(kcal, macroInput, editCalories, decimalComma)
    StSheet(
        onDismissRequest = onDismiss,
        title = stringResource(Res.string.common__ui_edit),
        description = e.name?.takeIf { it.isNotBlank() },
        testTag = "entry-edit-sheet",
        footer = {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                StButton(stringResource(Res.string.common__ui_cancel), onDismiss, variant = StButtonVariant.Outline)
                StButton(
                    stringResource(Res.string.common__ui_save),
                    { values?.let { v -> onSave(name, v.calories, v.macros) } },
                    enabled = values != null, modifier = Modifier.testTag("entry-edit-save"),
                )
            }
        },
    ) {
        StTextField(
            name, { name = it }, label = stringResource(Res.string.dashboard__entries_namefieldlabel),
            placeholder = stringResource(Res.string.dashboard__entries_foodnameplaceholder), fieldModifier = Modifier.testTag("entry-edit-name"),
        )
        if (editCalories) {
            EditAmountField(
                kcal, { kcal = it }, stringResource(Res.string.dashboard__entries_calorieslabel), "kcal",
                errors[Metric.Calories.key], decimalComma, "entry-edit-kcal",
                if (focus == Metric.Calories) Modifier.focusRequester(focusField) else Modifier,
            )
        }
        for ((m, st) in macroText) {
            EditAmountField(
                st.value, { st.value = it }, "${macroLabel(m)} (g)", "g", errors[m.key], decimalComma, "entry-edit-${m.key}",
                if (m == focus) Modifier.focusRequester(focusField) else Modifier,
            )
        }
        // Opened from a macro chip or the kcal: that field takes focus (and the keypad).
        // Here, inside the sheet, so the field exists by the time the effect runs.
        // When the calories are computed there is no kcal field, so a kcal tap focuses nothing.
        val hasField = if (focus == Metric.Calories) editCalories else focus in macroText
        if (focus != null && hasField) LaunchedEffect(e.id, focus) { focusField.requestFocus() }
    }
}

/** One amount field of the edit sheet: expression input, "= n" preview, the web's error wording. */
@Composable
private fun EditAmountField(
    value: String, onChange: (String) -> Unit, label: String, unit: String, err: FieldCheck?, decimalComma: Boolean, tag: String,
    focus: Modifier = Modifier,
) {
    val preview = if (err == null) amountPreview(value, 1, decimalComma) else null
    StTextField(
        value, { onChange(it.take(AmountExpression.MAX_LENGTH)) }, label = label, isError = err != null,
        helper = err?.let { checkText(it, 1, computed = false) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
        trailing = {
            Text(
                if (preview != null) "= $preview" else unit, style = MaterialTheme.typography.bodySmall,
                color = LocalStColors.current.mutedFg, maxLines = 1, modifier = Modifier.testTag("$tag-preview"),
            )
        },
        fieldModifier = focus.testTag(tag),
    )
}
