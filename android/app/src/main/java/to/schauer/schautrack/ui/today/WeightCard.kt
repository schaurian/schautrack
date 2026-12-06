package to.schauer.schautrack.ui.today

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.R
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.theme.LocalStColors
import java.time.LocalDate
import java.util.Locale

/** "72.5", "72.0" — the web's formatDecimal. */
internal fun formatDecimal(v: Double): String =
    // The web's formatDecimal: always one fraction digit, in the user's locale, no grouping.
    java.text.NumberFormat.getNumberInstance(Locale.getDefault()).apply {
        minimumFractionDigits = 1; maximumFractionDigits = 1; isGroupingUsed = false
    }.format(v)

/**
 * The weight row (web WeightRow): the day's reading with body fat, or "No
 * weigh-in for this day" and the last reading, and Add/Edit opening a sheet
 * with weight, body fat (when the body-fat feature is on), Save and Delete.
 */
@Composable
internal fun WeightCard(s: TodayState, vm: TodayViewModel) {
    val c = LocalStColors.current
    var open by rememberSaveable { mutableStateOf(false) }
    val w = s.weight
    val last = if (w == null) s.lastWeight else null
    if (w == null && last == null && !s.canEdit) return
    val unit = s.me.user.weightUnit
    val bodyFat = w?.bodyFat
    val showBodyFat = if (s.canEdit) s.me.features.bodyFat && bodyFat != null else bodyFat != null
    StCard(Modifier.testTag("weight-card")) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.dashboard__weight_sectiontitle), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
                if (w != null) {
                    Text(
                        buildAnnotatedString {
                            append(formatDecimal(w.weight))
                            withStyle(SpanStyle(fontSize = MaterialTheme.typography.bodyMedium.fontSize, fontWeight = FontWeight.Normal, color = c.mutedFg)) { append(" $unit") }
                            if (showBodyFat) {
                                withStyle(SpanStyle(fontSize = MaterialTheme.typography.bodyLarge.fontSize, fontWeight = FontWeight.Normal, color = c.mutedFg)) {
                                    append("   ${formatDecimal(bodyFat!!)}%")
                                }
                            }
                        },
                        Modifier.padding(top = 4.dp).testTag("weight-value"),
                        style = MaterialTheme.typography.headlineSmall.copy(fontFeatureSettings = "tnum", letterSpacing = MaterialTheme.typography.bodyLarge.letterSpacing),
                        color = c.cardFg,
                    )
                } else {
                    Column(Modifier.padding(top = 4.dp)) {
                        Text(stringResource(R.string.dashboard__daycards_weightnone), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                        if (last != null) {
                            Text(
                                stringResource(R.string.dashboard__daycards_weightlast, "${formatDecimal(last.weight)} $unit", formatDayLong(LocalDate.parse(last.date))),
                                style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, modifier = Modifier.testTag("weight-last"),
                            )
                        }
                    }
                }
            }
            if (s.canEdit) {
                StButton(
                    stringResource(if (w != null) R.string.dashboard__daycards_editweight else R.string.dashboard__daycards_addweight),
                    { open = true }, variant = StButtonVariant.Outline, size = StButtonSize.Sm,
                    icon = if (w != null) LucideIcons.Pencil else LucideIcons.Plus, modifier = Modifier.testTag("weight-edit"),
                )
            }
        }
    }
    if (open && s.canEdit) WeightSheet(s, vm, onClose = { open = false })
}

@Composable
private fun WeightSheet(s: TodayState, vm: TodayViewModel, onClose: () -> Unit) {
    val w = s.weight
    var weight by rememberSaveable { mutableStateOf(w?.weight?.let(::formatDecimal).orEmpty()) }
    var bodyFat by rememberSaveable { mutableStateOf(w?.bodyFat?.let(::formatDecimal).orEmpty()) }
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    val weightOk = parseDecimal(weight)?.let { it > 0 } == true
    val bodyFatUsable = weightOk
    StSheet(
        onDismissRequest = onClose,
        title = stringResource(if (w != null) R.string.dashboard__daycards_editweight else R.string.dashboard__daycards_addweight),
        description = formatDayLong(s.selected),
        testTag = "weight-sheet",
        footer = {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (w != null) {
                    StButton(
                        stringResource(R.string.dashboard__weight_deletebutton), { confirmDelete = true },
                        variant = StButtonVariant.DestructiveOutline, enabled = !s.savingWeight, modifier = Modifier.testTag("weight-delete"),
                    )
                }
                Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                    StButton(stringResource(R.string.common__ui_cancel), onClose, variant = StButtonVariant.Outline)
                    StButton(
                        stringResource(R.string.common__ui_save),
                        { vm.saveWeight(weight, bodyFat) { ok -> if (ok) onClose() } },
                        enabled = weightOk, loading = s.savingWeight, modifier = Modifier.testTag("weight-save"),
                    )
                }
            }
        },
    ) {
        StTextField(
            weight, { weight = it.filter { ch -> ch.isDigit() || ch == '.' || ch == ',' }.take(6) },
            label = stringResource(R.string.dashboard__weight_weightinunitarialabel, s.me.user.weightUnit),
            placeholder = s.lastWeight?.weight?.let(::formatDecimal) ?: "0.0",
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            fieldModifier = Modifier.testTag("weight-input"),
        )
        if (s.me.features.bodyFat) {
            StTextField(
                bodyFat, { bodyFat = it.filter { ch -> ch.isDigit() || ch == '.' || ch == ',' }.take(5) },
                label = stringResource(R.string.dashboard__weight_bodyfatarialabel),
                placeholder = stringResource(R.string.dashboard__weight_bodyfatplaceholder),
                helper = stringResource(if (bodyFatUsable) R.string.dashboard__weight_bodyfathint else R.string.dashboard__weight_bodyfatneedsweight),
                enabled = bodyFatUsable,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                fieldModifier = Modifier.testTag("body-fat-input"),
            )
        }
    }
    if (confirmDelete) {
        StAlertDialog(
            title = stringResource(R.string.dashboard__weight_deleteentrytitle),
            confirmLabel = stringResource(R.string.dashboard__weight_deletebutton),
            onConfirm = {
                confirmDelete = false
                vm.deleteWeight { onClose() }
            },
            onDismissRequest = { confirmDelete = false },
            destructive = true,
        )
    }
}
