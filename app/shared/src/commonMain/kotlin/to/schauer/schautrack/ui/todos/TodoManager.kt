package to.schauer.schautrack.ui.todos

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Schedule
import to.schauer.schautrack.data.model.Todo
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.design.stToggleColors
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

private val DAY_LABELS = listOf(
    Res.string.dashboard__todos_days_mon, Res.string.dashboard__todos_days_tue, Res.string.dashboard__todos_days_wed,
    Res.string.dashboard__todos_days_thu, Res.string.dashboard__todos_days_fri, Res.string.dashboard__todos_days_sat,
    Res.string.dashboard__todos_days_sun,
)

/** The web's TimePicker grid: 24 hours, minutes in steps of 5 (an off-grid stored minute keeps its chip). */
private val HOURS = (0..23).map { it.toString().padStart(2, '0') }
private val MINUTES = (0 until 60 step 5).map { it.toString().padStart(2, '0') }

/**
 * Todo definitions (L3), the web's TodoManager: each todo with its time and
 * schedule, Edit (inline form) and Remove, then "Add todo". Used inside the
 * Settings section and the Today card's "Manage todos" sheet. [startAdding]
 * opens the add form at once (the card's "Add a todo").
 */
@Composable
fun TodoManager(
    apis: Apis,
    onChanged: () -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
    startAdding: Boolean = false,
    key: String = "todo-manager",
) {
    val vm: TodoManagerViewModel = viewModel(key = key) { TodoManagerViewModel(apis.todos, onChanged, onSessionExpired) }
    val s by vm.state.collectAsStateWithLifecycle()
    val toasts = LocalStToastState.current
    val toastText = s.toast?.let { stringResource(it) }
    LaunchedEffect(toastText) {
        if (toastText != null) {
            toasts.show(toastText)
            vm.consumeToast()
        }
    }
    LaunchedEffect(Unit) {
        vm.load()
        if (startAdding && vm.state.value.adding == null) vm.startAdd()
    }

    Column(modifier.fillMaxWidth().testTag("todo-manager"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        when {
            s.loading -> repeat(2) { StSkeleton(Modifier.fillMaxWidth().height(36.dp), RoundedCornerShape(StRadius.md)) }
            s.todos.isNotEmpty() -> Column {
                s.todos.forEachIndexed { i, t ->
                    if (i > 0) StSeparator()
                    if (s.editingId == t.id) {
                        TodoFormView(
                            form = s.editing,
                            onChange = vm::updateEdit,
                            submitLabel = stringResource(Res.string.dashboard__todos_savebutton),
                            saving = s.saving,
                            onSubmit = vm::saveEdit,
                            onCancel = vm::cancelEdit,
                            tag = "todo-edit-form",
                            modifier = Modifier.padding(vertical = 12.dp),
                        )
                    } else {
                        TodoDefinitionRow(t, s.saving, onEdit = { vm.startEdit(t) }, onRemove = { vm.delete(t.id) })
                    }
                }
            }
        }
        val adding = s.adding
        if (adding != null) {
            if (s.todos.isNotEmpty()) StSeparator()
            TodoFormView(
                form = adding,
                onChange = vm::updateAdd,
                submitLabel = stringResource(Res.string.dashboard__todos_addbutton),
                saving = s.saving,
                onSubmit = vm::create,
                onCancel = vm::cancelAdd,
                tag = "todo-add-form",
            )
        } else {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                StButton(
                    stringResource(Res.string.dashboard__todos_addtodomanagerbutton),
                    onClick = vm::startAdd,
                    modifier = Modifier.testTag("todo-add"),
                    size = StButtonSize.Sm,
                    icon = LucideIcons.Plus,
                )
            }
        }
    }
}

@Composable
private fun scheduleLabel(s: Schedule): String {
    if (s.type != "weekdays") return stringResource(Res.string.dashboard__todos_dailyoption)
    val labels = DAY_LABELS.map { stringResource(it) }
    return s.days.orEmpty().filter { it in 1..7 }.joinToString(", ") { labels[it - 1] }
}

@Composable
private fun TodoDefinitionRow(t: Todo, saving: Boolean, onEdit: () -> Unit, onRemove: () -> Unit) {
    val c = LocalStColors.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 6.dp).testTag("todo-def-${t.id}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text(t.name, style = MaterialTheme.typography.bodyMedium, color = c.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val sched = scheduleLabel(t.schedule)
            Text(
                if (t.timeOfDay != null) "${t.timeOfDay} · $sched" else sched,
                style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
            )
        }
        StButton(
            stringResource(Res.string.dashboard__todos_editbutton), onClick = onEdit,
            modifier = Modifier.testTag("todo-def-edit-${t.id}"),
            variant = StButtonVariant.Outline, size = StButtonSize.Sm, enabled = !saving,
        )
        StButton(
            stringResource(Res.string.dashboard__todos_removebutton), onClick = onRemove,
            modifier = Modifier.testTag("todo-def-remove-${t.id}"),
            variant = StButtonVariant.DestructiveOutline, size = StButtonSize.Sm, enabled = !saving,
        )
    }
}

@Composable
private fun TodoFormView(
    form: TodoForm,
    onChange: ((TodoForm) -> TodoForm) -> Unit,
    submitLabel: String,
    saving: Boolean,
    onSubmit: () -> Unit,
    onCancel: () -> Unit,
    tag: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxWidth().testTag(tag), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        StTextField(
            value = form.name,
            onValueChange = { v -> onChange { it.copy(name = v.take(TODO_NAME_MAX)) } },
            placeholder = stringResource(Res.string.dashboard__todos_nameplaceholder),
            fieldModifier = Modifier.testTag("$tag-name"),
        )
        StToggleGroup(
            selected = form.daily,
            items = listOf(
                true to stringResource(Res.string.dashboard__todos_dailyoption),
                false to stringResource(Res.string.dashboard__todos_specificdaysoption),
            ),
            onSelect = { daily -> onChange { if (daily) it.withDaily() else it.withWeekdays() } },
            fill = true,
            testTagPrefix = "$tag-schedule",
        )
        if (!form.daily) DayChips(form.days, onToggle = { d -> onChange { it.toggleDay(d) } }, tag = "$tag-day")
        TimeField(form.time, onChange = { t -> onChange { it.copy(time = t) } }, tag = "$tag-time")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
            StButton(
                stringResource(Res.string.dashboard__todos_cancelbutton), onClick = onCancel,
                modifier = Modifier.testTag("$tag-cancel"), variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
            )
            StButton(
                submitLabel, onClick = onSubmit, modifier = Modifier.testTag("$tag-submit"),
                size = StButtonSize.Sm, enabled = form.valid, loading = saving,
            )
        }
    }
}

/** A chip that toggles (multi-select), styled as a toggle-group item. */
@Composable
private fun Chip(label: String, on: Boolean, onToggle: () -> Unit, modifier: Modifier = Modifier, role: Role = Role.Checkbox) {
    val c = LocalStColors.current
    val (bg, fg) = stToggleColors(on, c)
    val shape = RoundedCornerShape(StRadius.md)
    Box(
        modifier.heightIn(min = StSize.control).clip(shape).background(bg, shape)
            .border(1.dp, if (on) c.primary else c.input, shape)
            .toggleable(on, role = role) { onToggle() },
        contentAlignment = Alignment.Center,
    ) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = fg, maxLines = 1)
    }
}

/** The web's weekday chips, Monday first; the last selected day cannot be cleared. */
@Composable
private fun DayChips(days: Set<Int>, onToggle: (Int) -> Unit, tag: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        DAY_LABELS.forEachIndexed { i, res ->
            val day = i + 1
            Chip(stringResource(res), day in days, { onToggle(day) }, Modifier.weight(1f).testTag("$tag-$day"))
        }
    }
}

/**
 * The web's TimePicker: a field-shaped trigger ("Set time" or HH:MM) that
 * opens hour and minute chips — tapping, never typing. It opens inline
 * rather than as a second sheet, because sheets never stack. Picking either
 * half alone still yields a full HH:MM.
 */
@Composable
private fun TimeField(value: String?, onChange: (String?) -> Unit, tag: String) {
    val c = LocalStColors.current
    var open by remember { mutableStateOf(false) }
    val hour = value?.substringBefore(':')
    val minute = value?.substringAfter(':', "")?.takeIf { it.isNotEmpty() }
    val label = stringResource(Res.string.dashboard__todos_timeofdayarialabel)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val shape = RoundedCornerShape(StRadius.md)
            Row(
                Modifier.heightIn(min = StSize.control).clip(shape).border(1.dp, if (open) c.ring else c.input, shape)
                    .clickable(role = Role.Button) { open = !open }
                    .semantics { contentDescription = label }
                    .padding(horizontal = 12.dp)
                    .testTag("$tag-trigger"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(LucideIcons.Clock, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
                Text(
                    value ?: stringResource(Res.string.dashboard__todos_settimebutton),
                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = if (value != null) FontWeight.SemiBold else FontWeight.Normal),
                    color = if (value != null) c.foreground else c.mutedFg,
                )
            }
            if (value != null) {
                StButton(
                    stringResource(Res.string.dashboard__todos_clearbutton), onClick = { onChange(null); open = false },
                    modifier = Modifier.testTag("$tag-clear"), variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
                )
            }
        }
        if (open) {
            ChipGrid(stringResource(Res.string.dashboard__todos_hourlabel), HOURS, hour, { h -> onChange("$h:${minute ?: "00"}") }, "$tag-h")
            val minutes = if (minute != null && minute !in MINUTES) (MINUTES + minute).sorted() else MINUTES
            ChipGrid(stringResource(Res.string.dashboard__todos_minutelabel), minutes, minute, { m -> onChange("${hour ?: "00"}:$m") }, "$tag-m")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                StButton(
                    stringResource(Res.string.dashboard__todos_donebutton), onClick = { open = false },
                    modifier = Modifier.testTag("$tag-done"), variant = StButtonVariant.Secondary, size = StButtonSize.Sm,
                )
            }
        }
    }
}

@Composable
private fun ChipGrid(title: String, values: List<String>, selected: String?, onPick: (String) -> Unit, tag: String) {
    val c = LocalStColors.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = MaterialTheme.typography.labelMedium, color = c.mutedFg)
        values.chunked(6).forEach { row ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                row.forEach { v -> Chip(v, v == selected, { onPick(v) }, Modifier.weight(1f).testTag("$tag-$v"), Role.RadioButton) }
                repeat(6 - row.size) { Spacer(Modifier.weight(1f)) }
            }
        }
    }
}
