package to.schauer.schautrack.ui.todos

import kotlinx.datetime.toLocalDateTime
import to.schauer.schautrack.data.daysBetween
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filter
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.data.model.TodoDayItem
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StCheckbox
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize
import kotlinx.datetime.LocalDate

/** Plan L1/L3: events refetch within this debounce. */
const val EVENT_DEBOUNCE_MS = 300L

/** How a row reads, as the web's TodoList decides it (without its hue: Decided question 6). */
enum class TodoRowState { Completed, Overdue, Upcoming }

/** The web's `getTodoState`: [today] is the server's, [now] HH:MM in the user's timezone. */
fun todoRowState(item: TodoDayItem, viewDate: LocalDate, today: LocalDate, now: String): TodoRowState = when {
    item.completed -> TodoRowState.Completed
    viewDate < today -> TodoRowState.Overdue
    viewDate > today -> TodoRowState.Upcoming
    item.timeOfDay == null -> TodoRowState.Overdue
    item.timeOfDay <= now -> TodoRowState.Overdue
    else -> TodoRowState.Upcoming
}

/** Days between [missedSince] and the viewed day; null when not before it (the web shows no badge then). */
fun missedDays(missedSince: String?, viewDate: LocalDate): Long? {
    val since = missedSince?.let { runCatching { LocalDate.parse(it) }.getOrNull() } ?: return null
    return daysBetween(since, viewDate).takeIf { it > 0 }
}

/**
 * Today's todos card (L3) for [date]; [userId] is the friend being viewed
 * (null = self), and [readOnly] hides every write. Today places it.
 * Shown for self when `features.todos` is on; for a friend when they share
 * todos (else "Not shared"). Ticks are optimistic; "Manage todos" opens the
 * definitions in a sheet, as the web's "Edit" does inline.
 */
@Composable
fun TodosCard(
    apis: Apis,
    me: Me,
    nav: NavState,
    date: LocalDate,
    userId: Long?,
    readOnly: Boolean,
    events: SharedFlow<ServerEvent>,
    modifier: Modifier = Modifier,
    onSessionExpired: () -> Unit = {},
) {
    if (!todosCardVisible(me, userId)) return
    val canEdit = !readOnly && userId == null
    val vm: TodosCardViewModel = viewModel(key = "todos-card-${userId ?: "me"}-$date-$canEdit") {
        TodosCardViewModel(apis.todos, date, userId, !canEdit, onSessionExpired)
    }
    val s by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(vm) { vm.onShown() }
    val toasts = LocalStToastState.current
    val toastText = s.toast?.let { stringResource(it) }
    LaunchedEffect(toastText) {
        if (toastText != null) {
            toasts.show(toastText)
            vm.consumeToast()
        }
    }
    val viewed = userId ?: me.user.id
    LaunchedEffect(vm, events) {
        events.filter { it.isResync || (it.name == "todo-change" && (it.sourceUserId == null || it.sourceUserId == viewed)) }
            .collectLatest {
                delay(EVENT_DEBOUNCE_MS)
                vm.load()
            }
    }
    var managing by remember { mutableStateOf(false) }
    var addOnOpen by remember { mutableStateOf(false) }
    val c = LocalStColors.current
    val title = stringResource(Res.string.dashboard__todos_sectiontitle)

    if (s.notShared) {
        StCard(modifier.testTag("todos-card")) {
            DayCardHeader(title) {}
            Text(stringResource(Res.string.common__ui_notshared), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
        return
    }

    StCard(modifier.testTag("todos-card")) {
        DayCardHeader(
            title,
            meta = if (s.items.isEmpty()) null else {
                {
                    Text(
                        stringResource(Res.string.dashboard__todos_progresscount, s.completed, s.items.size),
                        Modifier.testTag("todos-progress"),
                        style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                    )
                }
            },
        ) {
            if (canEdit) {
                StButton(
                    stringResource(Res.string.dashboard__daycards_managetodos),
                    onClick = { managing = true },
                    // The web's ghost "Manage todos" with the ListChecks icon.
                    modifier = Modifier.testTag("todos-manage"),
                    variant = StButtonVariant.Ghost, size = StButtonSize.Sm, icon = LucideIcons.ListChecks,
                )
            }
        }
        when {
            s.loading -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                repeat(2) { StSkeleton(Modifier.fillMaxWidth().height(20.dp), RoundedCornerShape(4.dp)) }
            }
            s.failed -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(Res.string.common__ui_errorstate_body), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                StButton(stringResource(Res.string.common__ui_errorstate_retry), onClick = vm::load, variant = StButtonVariant.Ghost, size = StButtonSize.Sm)
            }
            // The web's empty card: a right-aligned outline "+ Add a todo".
            s.items.isEmpty() -> if (canEdit) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    StButton(
                        stringResource(Res.string.dashboard__todos_addtodobutton),
                        onClick = { addOnOpen = true; managing = true },
                        modifier = Modifier.testTag("todos-add-first"),
                        variant = StButtonVariant.Outline, icon = LucideIcons.Plus,
                    )
                }
            }
            else -> TodoRows(s.items, date, LocalDate.parse(me.server.today), me.user.timezone, canEdit, s.pending, vm::toggle)
        }
    }

    if (managing) {
        StSheet(
            onDismissRequest = { managing = false; addOnOpen = false },
            title = title,
            testTag = "todos-manage-sheet",
            // The web dialog's footer: Done closes the manager.
            footer = {
                StButton(
                    stringResource(Res.string.dashboard__todos_donebutton), { managing = false; addOnOpen = false },
                    Modifier.fillMaxWidth().testTag("todos-manage-done"), variant = StButtonVariant.Outline,
                )
            },
        ) {
            TodoManager(apis, onChanged = vm::load, onSessionExpired = onSessionExpired, startAdding = addOnOpen, key = "todo-manager-card-$date")
        }
    }
}

@Composable
private fun TodoRows(
    items: List<TodoDayItem>,
    date: LocalDate,
    today: LocalDate,
    timezone: String,
    canEdit: Boolean,
    pending: Set<Long>,
    onToggle: (Long) -> Unit,
) {
    val c = LocalStColors.current
    val now = remember(timezone) {
        val zone = runCatching { kotlinx.datetime.TimeZone.of(timezone) }.getOrDefault(kotlinx.datetime.TimeZone.currentSystemDefault())
        val t = kotlin.time.Clock.System.now().toLocalDateTime(zone).time
        t.hour.toString().padStart(2, '0') + ":" + t.minute.toString().padStart(2, '0')
    }
    Column {
        items.forEachIndexed { i, item ->
            if (i > 0) StSeparator()
            val state = todoRowState(item, date, today, now)
            Row(
                Modifier.fillMaxWidth().heightIn(min = StSize.control).testTag("todo-row-${item.id}"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        item.name,
                        Modifier.weight(1f, fill = false),
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (state == TodoRowState.Overdue) c.foreground else c.mutedFg,
                        textDecoration = if (state == TodoRowState.Completed) TextDecoration.LineThrough else null,
                        maxLines = 2, overflow = TextOverflow.Ellipsis,
                    )
                    missedDays(item.missedSince, date)?.let { d ->
                        val label = if (d == 1L) stringResource(Res.string.dashboard__todos_missedyesterday)
                        else pluralStringResource(Res.plurals.dashboard__todos_misseddaysago, d.toInt(), d.toInt())
                        StBadge(label, Modifier.testTag("todo-missed-${item.id}"), variant = StBadgeVariant.Outline)
                    }
                }
                if (item.timeOfDay != null) {
                    Text(item.timeOfDay, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                }
                if (item.streak > 1) {
                    Text(
                        pluralStringResource(Res.plurals.dashboard__todos_streakdays, item.streak, item.streak),
                        Modifier.testTag("todo-streak-${item.id}"),
                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = c.foreground,
                    )
                }
                val a11y = if (item.completed) stringResource(Res.string.dashboard__todos_uncheckarialabel, item.name)
                else stringResource(Res.string.dashboard__todos_checkarialabel, item.name)
                StCheckbox(
                    checked = item.completed,
                    onCheckedChange = if (canEdit) ({ _ -> onToggle(item.id) }) else null,
                    modifier = Modifier.semantics { contentDescription = a11y },
                    enabled = canEdit && item.id !in pending,
                    testTag = "todo-check-${item.id}",
                )
            }
        }
    }
}

/**
 * The day cards' header, as the web's SectionLabel: the title on the left and
 * small items (count, action) on the right, on one centred line.
 */
@Composable
fun DayCardHeader(title: String, meta: (@Composable () -> Unit)? = null, right: @Composable () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = StSize.control),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // The web's header: [meta] (e.g. the todos' "1/1") sits right after the title, the
        // actions at the far end.
        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, Modifier.weight(1f, fill = false), style = MaterialTheme.typography.titleMedium, color = LocalStColors.current.cardFg)
            meta?.invoke()
        }
        right()
    }
}
