package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.platform.Strings
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.addfood.AddFoodScope
import to.schauer.schautrack.ui.addfood.DraftError
import to.schauer.schautrack.ui.addfood.FieldCheck
import to.schauer.schautrack.ui.addfood.FoodDraft
import to.schauer.schautrack.ui.addfood.SavedFoodsFail
import to.schauer.schautrack.ui.addfood.SavedFoodsMessage
import to.schauer.schautrack.ui.addfood.SavedFoodsState
import to.schauer.schautrack.ui.addfood.SavedFoodsViewModel
import to.schauer.schautrack.ui.addfood.macroLabel
import to.schauer.schautrack.ui.addfood.savedSummary
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/**
 * Settings → Saved foods (L2): a card with the count and "Manage saved foods",
 * which opens the manager sheet (search, + New, edit, delete with Undo). The
 * web shows it inside the AI group.
 */
@Composable
fun SavedFoodsSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: SavedFoodsViewModel = viewModel(key = "saved-foods-settings") { SavedFoodsViewModel(apis) }
    val s by vm.state.collectAsStateWithLifecycle()
    var open by rememberSaveable { mutableStateOf(false) }
    val enabledMacros = remember(me) { Metric.macros.filter { me.user.enabled[it] } }
    SavedFoodsMessages(vm, me, events, onSessionExpired)

    StCard(
        modifier.fillMaxWidth().testTag("settings-saved-foods"),
        title = stringResource(Res.string.settings__savedfoods_heading),
        description = pluralStringResource(Res.plurals.settings__savedfoods_description, s.foods.size, s.foods.size),
    ) {
        StButton(
            stringResource(Res.string.settings__savedfoods_manage), { open = true },
            Modifier.fillMaxWidth().testTag("saved-foods-manage"), variant = StButtonVariant.Outline,
        )
    }
    if (open) {
        StSheet(
            onDismissRequest = { open = false; vm.cancel() },
            title = stringResource(Res.string.dashboard__savedfoods_modaltitle),
            testTag = "saved-foods-sheet",
        ) {
            SavedFoodsManagerBody(vm, s, me.user.enabled.calories, enabledMacros)
        }
    }
}

/** Toasts and live reloads of a saved-foods manager; shared by Settings and the Add food sheet. */
@Composable
internal fun SavedFoodsMessages(vm: SavedFoodsViewModel, me: Me, events: SharedFlow<ServerEvent>?, onSessionExpired: () -> Unit) {
    val toasts = LocalStToastState.current
    val res = Strings
    if (events != null) LaunchedEffect(vm) {
        events.collect { if (it.isResync || (it.name == "saved-food-change" && it.sourceUserId in listOf(null, me.user.id))) vm.load() }
    }
    LaunchedEffect(vm) {
        vm.messages.collect { m ->
            when (m) {
                is SavedFoodsMessage.Deleted -> toasts.show(
                    res.getString(Res.string.dashboard__savedfoods_toastdeleted, m.food.name),
                    res.getString(Res.string.dashboard__savedfoods_undolabel),
                    onAction = { AddFoodScope.launch { vm.restore(m.food) } },
                )
                is SavedFoodsMessage.Failed -> toasts.show(
                    m.detail ?: res.getString(
                        when (m.kind) {
                            SavedFoodsFail.Save -> Res.string.dashboard__savedfoods_toastsavefailed
                            SavedFoodsFail.Update -> Res.string.dashboard__savedfoods_toastupdatefailed
                            SavedFoodsFail.Delete -> Res.string.dashboard__savedfoods_toastdeletefailed
                            SavedFoodsFail.Restore -> Res.string.dashboard__savedfoods_toastrestorefailed
                        },
                    ),
                )
                SavedFoodsMessage.SessionExpired -> onSessionExpired()
            }
        }
    }
}

/** The manager on its own (search, + New, editable rows), for the Add food sheet's Saved foods → Manage. */
@Composable
internal fun SavedFoodsManager(apis: Apis, me: Me, onSessionExpired: () -> Unit, key: String) {
    val vm: SavedFoodsViewModel = viewModel(key = key) { SavedFoodsViewModel(apis) }
    LaunchedEffect(vm) { vm.onShown() }
    val s by vm.state.collectAsStateWithLifecycle()
    val enabledMacros = remember(me) { Metric.macros.filter { me.user.enabled[it] } }
    SavedFoodsMessages(vm, me, null, onSessionExpired)
    SavedFoodsManagerBody(vm, s, me.user.enabled.calories, enabledMacros)
}

@Composable
private fun SavedFoodsManagerBody(vm: SavedFoodsViewModel, s: SavedFoodsState, caloriesEnabled: Boolean, macros: List<Metric>) {
    val c = LocalStColors.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        StTextField(
            s.search, vm::setSearch, Modifier.weight(1f),
            placeholder = stringResource(Res.string.dashboard__savedfoods_searchplaceholder),
            leading = { Icon(LucideIcons.Search, null, tint = c.mutedFg, modifier = Modifier.size(16.dp)) },
            fieldModifier = Modifier.testTag("saved-foods-search"),
        )
        if (s.draft?.id != null || s.draft == null) {
            StButton(stringResource(Res.string.dashboard__savedfoods_newbutton), vm::startNew, Modifier.testTag("saved-foods-new"), size = StButtonSize.Sm, icon = LucideIcons.Plus)
        }
    }
    s.draft?.takeIf { it.id == null }?.let { DraftEditor(vm, s, it, caloriesEnabled, macros) }
    when {
        s.loading -> PageSkeleton(PageSkeletonVariant.List)
        s.failed -> ErrorState(onRetry = vm::load)
        else -> {
            val q = s.search.trim().lowercase()
            val shown = s.foods.filter { q.isEmpty() || it.name.lowercase().contains(q) }
            if (shown.isEmpty() && s.draft == null) {
                EmptyState(
                    LucideIcons.Star,
                    if (q.isNotEmpty()) stringResource(Res.string.dashboard__savedfoods_nomatches) else stringResource(Res.string.dashboard__savedfoods_emptystate),
                )
            }
            for (food in shown) {
                if (s.draft?.id == food.id) DraftEditor(vm, s, s.draft, caloriesEnabled, macros)
                else FoodRow(vm, s, food, caloriesEnabled, macros)
            }
        }
    }
}

@Composable
private fun FoodRow(vm: SavedFoodsViewModel, s: SavedFoodsState, food: SavedFood, caloriesEnabled: Boolean, macros: List<Metric>) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.lg)
    Row(
        Modifier.fillMaxWidth().border(1.dp, c.border, shape).padding(start = 12.dp, top = 4.dp, bottom = 4.dp).testTag("saved-foods-row-${food.id}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // Tapping the food opens its editor, as tapping the name does on the web;
        // there is no separate Edit button.
        Row(
            Modifier.weight(1f).heightIn(min = StSize.control)
                .clickable(onClickLabel = stringResource(Res.string.common__ui_edit), role = Role.Button) { vm.edit(food) }
                .testTag("saved-foods-open-${food.id}"),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            food.emoji?.let { Text(it, style = MaterialTheme.typography.bodyLarge) }
            Column(Modifier.weight(1f)) {
                Text(
                    food.name, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = c.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                val summary = savedSummary(food, caloriesEnabled, macros)
                if (summary.isNotEmpty()) Text(summary, style = MaterialTheme.typography.bodySmall, color = c.mutedFg, maxLines = 1)
            }
            if (food.useCount > 0) Text("${food.useCount}×", style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
        }
        StIconButton(
            LucideIcons.Trash, stringResource(Res.string.dashboard__savedfoods_deletesavedfoodarialabel), { vm.delete(food) },
            Modifier.testTag("saved-foods-delete-${food.id}"), enabled = s.busy == null,
        )
    }
}

@Composable
private fun DraftEditor(vm: SavedFoodsViewModel, s: SavedFoodsState, d: FoodDraft, caloriesEnabled: Boolean, macros: List<Metric>) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.lg)
    Column(
        Modifier.fillMaxWidth().border(1.dp, c.ring, shape).padding(12.dp).testTag("saved-foods-draft"),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Top) {
            StTextField(
                d.emoji, { vm.onDraft(d.copy(emoji = it.take(16))) }, Modifier.width(64.dp),
                placeholder = "🙂", isError = s.draftError == DraftError.Emoji,
                fieldModifier = Modifier.testTag("saved-foods-emoji"),
            )
            StTextField(
                d.name, { vm.onDraft(d.copy(name = it.take(80))) }, Modifier.weight(1f),
                placeholder = stringResource(Res.string.dashboard__savedfoods_draftnameplaceholder),
                isError = s.draftError == DraftError.NameRequired,
                fieldModifier = Modifier.testTag("saved-foods-name"),
            )
        }
        val fields = buildList {
            if (caloriesEnabled) add(null)
            addAll(macros)
        }
        for (row in fields.chunked(3)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (m in row) {
                    val key = m?.key ?: "calories"
                    val value = if (m == null) d.calories else d.macros[m].orEmpty()
                    StTextField(
                        value,
                        { v -> vm.onDraft(if (m == null) d.copy(calories = v) else d.copy(macros = d.macros + (m to v))) },
                        Modifier.weight(1f),
                        label = stringResource(if (m == null) Res.string.dashboard__entries_calorieslabel else macroLabel(m)),
                        placeholder = "0", isError = key in s.fieldErrors,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                        fieldModifier = Modifier.testTag("saved-foods-$key"),
                    )
                }
                repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
            }
        }
        when (s.draftError) {
            DraftError.NameRequired -> StHelperText(stringResource(Res.string.dashboard__savedfoods_toastnamerequired), isError = true)
            DraftError.Emoji -> StHelperText(stringResource(Res.string.dashboard__savedfoods_changeemojititle), isError = true)
            DraftError.Value -> StHelperText(
                when (val e = s.fieldErrors.values.firstOrNull()) {
                    is FieldCheck.Range -> stringResource(Res.string.dashboard__entries_fieldrange, e.min, e.max)
                    else -> stringResource(Res.string.dashboard__entries_fieldinvalid)
                },
                isError = true,
            )
            null -> Unit
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
            StButton(stringResource(Res.string.dashboard__savedfoods_cancelbutton), vm::cancel, variant = StButtonVariant.Ghost, size = StButtonSize.Sm)
            StButton(
                if (d.id == null) stringResource(Res.string.dashboard__savedfoods_addbutton) else stringResource(Res.string.common__ui_save),
                { vm.save(macros) }, Modifier.testTag("saved-foods-save"), size = StButtonSize.Sm, loading = s.saving,
            )
        }
    }
}
