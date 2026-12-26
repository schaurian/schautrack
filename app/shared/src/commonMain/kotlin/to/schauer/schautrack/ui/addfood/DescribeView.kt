package to.schauer.schautrack.ui.addfood

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.intl.Locale
import androidx.compose.ui.text.intl.LocaleList
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import to.schauer.schautrack.resources.*
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import kotlin.math.roundToInt

/**
 * The Add food "Describe" view (the web's AIDescribePanel): type or dictate what
 * you ate; the AI answers with foods and grams, the grams are corrected here, and
 * the totals fill the form, where the entry is reviewed and tracked as after a photo.
 *
 * Voice is the keyboard's own dictation: a plain multi-line field that takes
 * whatever the keyboard inserts, with no send action on Enter and no silent cut
 * at the limit (a counter and an error instead), in the UI language so dictation
 * and autocorrect pick the right one.
 */
@Composable
internal fun ColumnScope.DescribeView(vm: AddFoodViewModel, s: AddFoodState) {
    if (s.photoConsentNeeded) {
        AiConsent(vm, s, "ai-describe-consent")
        return
    }
    PhotoEstimatesLeft(s.ai, Modifier.testTag("ai-usage"))
    if (s.aiBlocked) {
        StAlert(stringResource(Res.string.dashboard__entries_ailimitreachedtitle), Modifier.testTag("ai-limit"), variant = StAlertVariant.Destructive)
    }
    when (val phase = s.describe) {
        DescribePhase.Input, DescribePhase.Loading -> DescribeInput(vm, s, loading = phase == DescribePhase.Loading)
        is DescribePhase.Review -> DescribeReview(vm, phase)
        is DescribePhase.Failed -> {
            val msg = when (phase.error) {
                DescribeError.NoFood -> stringResource(Res.string.common__servererrors_nofoodindescription)
                DescribeError.Limit -> stringResource(Res.string.dashboard__entries_ailimitreachedtitle)
                DescribeError.ServerTooOld -> stringResource(Res.string.ai_describe_server_too_old)
                DescribeError.Generic -> stringResource(Res.string.dashboard__aiphoto_errorestimationfailedretry)
            }
            StAlert(msg, Modifier.testTag("describe-error"), variant = StAlertVariant.Destructive)
            StButton(stringResource(Res.string.dashboard__aidescribe_editbutton), vm::editDescription, Modifier.fillMaxWidth().testTag("describe-edit"))
            StButton(stringResource(Res.string.common__ui_back), { vm.back() }, Modifier.fillMaxWidth(), variant = StButtonVariant.Outline)
        }
    }
    s.ai.provider?.let {
        Text(
            stringResource(Res.string.dashboard__aidescribe_senttoprovidernotice, it),
            Modifier.fillMaxWidth().testTag("ai-provider-notice"),
            style = MaterialTheme.typography.bodySmall, color = LocalStColors.current.mutedFg, textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun DescribeInput(vm: AddFoodViewModel, s: AddFoodState, loading: Boolean) {
    val c = LocalStColors.current
    val length = descriptionLength(s.describeText)
    val tooLong = length > MAX_DESCRIPTION_CHARS
    val countText = stringResource(Res.string.dashboard__aidescribe_charcount, length, MAX_DESCRIPTION_CHARS)
    StTextField(
        s.describeText, vm::setDescribeText, Modifier.fillMaxWidth(),
        label = stringResource(Res.string.dashboard__aidescribe_label),
        placeholder = stringResource(Res.string.dashboard__aidescribe_placeholder),
        isError = tooLong, enabled = !loading, singleLine = false, minHeight = 112.dp,
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.Sentences,
            autoCorrectEnabled = true,
            keyboardType = KeyboardType.Text,
            // Enter is a newline, never "send": dictation may end a sentence with one.
            imeAction = ImeAction.Default,
            hintLocales = LocaleList(Locale.current),
        ),
        fieldModifier = Modifier.testTag("describe-text"),
    )
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
        Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Icon(LucideIcons.Mic, null, tint = c.mutedFg, modifier = Modifier.padding(top = 2.dp).size(14.dp))
            Text(stringResource(Res.string.dashboard__aidescribe_dictationhint), style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
        }
        Text(
            "$length/$MAX_DESCRIPTION_CHARS",
            Modifier.testTag("describe-count").semantics { contentDescription = countText },
            style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
            color = if (tooLong) c.destructiveText else c.mutedFg,
            fontWeight = if (tooLong) FontWeight.Medium else null,
        )
    }
    if (tooLong) {
        StHelperText(stringResource(Res.string.dashboard__aidescribe_toolong, MAX_DESCRIPTION_CHARS), isError = true, modifier = Modifier.testTag("describe-too-long"))
    }
    if (loading) StHelperText(stringResource(Res.string.dashboard__aiphoto_analyzingtext))
    StButton(
        stringResource(Res.string.dashboard__aiphoto_estimatebutton), vm::describe, Modifier.fillMaxWidth().testTag("describe-estimate"),
        enabled = vm.canDescribe(s) && !s.aiBlocked, loading = loading,
    )
}

@Composable
private fun DescribeReview(vm: AddFoodViewModel, r: DescribePhase.Review) {
    val c = LocalStColors.current
    StHelperText(stringResource(Res.string.dashboard__aidescribe_reviewhint))
    if (r.rows.isEmpty()) {
        val shape = RoundedCornerShape(StRadius.lg)
        Text(
            stringResource(Res.string.dashboard__aidescribe_noitems),
            Modifier.fillMaxWidth().border(1.dp, c.border, shape).padding(16.dp).testTag("describe-no-items"),
            style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, textAlign = TextAlign.Center,
        )
    } else {
        val shape = RoundedCornerShape(StRadius.lg)
        val itemsLabel = stringResource(Res.string.dashboard__aidescribe_itemslabel)
        Column(Modifier.fillMaxWidth().border(1.dp, c.border, shape).semantics { contentDescription = itemsLabel }) {
            r.rows.forEachIndexed { i, row ->
                if (i > 0) StSeparator()
                ItemRow(vm, row)
            }
        }
        val t = vm.describeTotals(r)
        Column(Modifier.testTag("describe-total"), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                stringResource(Res.string.dashboard__aidescribe_total, t.calories),
                style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"), fontWeight = FontWeight.SemiBold, color = c.foreground,
            )
            if (vm.enabledMacros.isNotEmpty()) {
                val parts = vm.enabledMacros.map { m -> stringResource(Res.string.dashboard__aidescribe_macrograms, stringResource(macroLabel(m)), t.macros[m] ?: 0) }
                Text(parts.joinToString(" · "), style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"), color = c.mutedFg)
            }
        }
    }
    val invalid = r.rows.any { it.invalid }
    if (invalid) StHelperText(stringResource(Res.string.dashboard__aidescribe_invalidgrams), isError = true)
    StButton(
        stringResource(Res.string.dashboard__aidescribe_usebutton), vm::useDescribed, Modifier.fillMaxWidth().testTag("describe-use"),
        enabled = r.rows.isNotEmpty() && !invalid,
    )
    StButton(
        stringResource(Res.string.dashboard__aidescribe_editbutton), vm::editDescription, Modifier.fillMaxWidth().testTag("describe-edit"),
        variant = StButtonVariant.Outline,
    )
}

@Composable
private fun ItemRow(vm: AddFoodViewModel, row: ReviewRow) {
    val c = LocalStColors.current
    val kcal = scaleItem(row.item, row.grams).calories.roundToInt()
    val gramsLabel = stringResource(Res.string.dashboard__aidescribe_gramsof, row.item.name)
    Row(
        Modifier.fillMaxWidth().padding(start = 12.dp, top = 8.dp, bottom = 8.dp, end = 4.dp).testTag("describe-item-${row.key}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text(row.item.name, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = c.foreground)
            Text(
                stringResource(Res.string.dashboard__timeline_kcal, kcal),
                Modifier.testTag("describe-item-kcal-${row.key}"),
                style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"), color = c.mutedFg,
            )
        }
        StTextField(
            row.text, { vm.setItemGrams(row.key, it) }, Modifier.width(96.dp),
            isError = row.invalid, textAlign = TextAlign.End,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            trailing = { Text("g", style = MaterialTheme.typography.bodySmall, color = c.mutedFg) },
            fieldModifier = Modifier.testTag("describe-grams-${row.key}").semantics { contentDescription = gramsLabel },
        )
        StIconButton(
            LucideIcons.X, stringResource(Res.string.dashboard__aidescribe_removeitem, row.item.name), { vm.removeItem(row.key) },
            Modifier.testTag("describe-remove-${row.key}"),
        )
    }
}
