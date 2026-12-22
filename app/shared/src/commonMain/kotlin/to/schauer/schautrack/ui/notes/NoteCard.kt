package to.schauer.schautrack.ui.notes

import to.schauer.schautrack.platform.beginBackgroundWork
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StSheet
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filter
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTextArea
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.todos.DayCardHeader
import kotlinx.datetime.LocalDate

/**
 * Today's note card (L3) for [date]: the note to read, and "Add a note" /
 * "Edit note" opening a sheet with an explicit Save, as on the web; read-only
 * for a friend ([userId] non-null with [readOnly]). Today places it.
 * Shown for self when `features.notes` is on; for a friend when they share
 * notes (else "Not shared").
 */
@Composable
fun NoteCard(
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
    if (!noteCardVisible(me, userId)) return
    val canEdit = !readOnly && userId == null
    val vm: NoteViewModel = viewModel(key = "note-card-${userId ?: "me"}-$date-$canEdit") {
        NoteViewModel(apis.notes, date, userId, !canEdit, onSessionExpired = onSessionExpired)
    }
    val s by vm.state.collectAsStateWithLifecycle()

    // The one leave path: off screen (tab, day or view switch) or app stopped.
    DisposableEffect(vm) { onDispose { vm.flush() } }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
        // iOS suspends a backgrounded app at once: ask for time until the save has landed.
        val end = beginBackgroundWork()
        vm.flush()?.invokeOnCompletion { end() } ?: end()
    }
    LaunchedEffect(vm) { vm.onShown() } // coming back: pick up what changed meanwhile (skipped while dirty)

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
        events.filter { it.isResync || (it.name == "note-change" && (it.sourceUserId == null || it.sourceUserId == viewed)) }
            .collectLatest {
                delay(300)
                vm.load()
            }
    }

    val c = LocalStColors.current
    val title = stringResource(Res.string.dashboard__notes_sectiontitle)
    if (s.notShared) {
        StCard(modifier.testTag("note-card")) {
            DayCardHeader(title) {}
            Text(stringResource(Res.string.common__ui_notshared), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
        return
    }
    // A linked account's day shows its note only when there is one to read (web NoteEditor: `!content && !canEdit` → nothing).
    if (!canEdit && (s.loading || s.failed || s.text.isEmpty())) return
    var editing by rememberSaveable(date) { mutableStateOf(false) }
    StCard(modifier.testTag("note-card")) {
        DayCardHeader(title) {
            if (s.saving) {
                Text(
                    stringResource(Res.string.dashboard__notes_savingindicator),
                    Modifier.testTag("note-saving"),
                    style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                )
            }
            // One pattern on every platform (design review r1 #10): the note
            // is read on the card and written in a sheet, as on the web.
            if (canEdit && !s.loading && !s.failed) {
                StButton(
                    stringResource(if (s.text.isEmpty()) Res.string.dashboard__daycards_addnote else Res.string.dashboard__daycards_editnote),
                    { editing = true }, Modifier.testTag("note-edit"),
                    variant = StButtonVariant.Outline, size = StButtonSize.Sm,
                    icon = if (s.text.isEmpty()) LucideIcons.Plus else LucideIcons.Pencil,
                )
            }
        }
        when {
            s.loading -> StSkeleton(Modifier.fillMaxWidth().height(64.dp), RoundedCornerShape(StRadius.md))
            s.failed -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(Res.string.common__ui_errorstate_body), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                StButton(stringResource(Res.string.common__ui_errorstate_retry), onClick = vm::load, variant = StButtonVariant.Ghost, size = StButtonSize.Sm)
            }
            s.text.isNotEmpty() -> Text(
                s.text, Modifier.testTag("note-text"),
                style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, maxLines = 3, overflow = TextOverflow.Ellipsis,
            )
        }
    }
    if (editing) NoteSheet(s, initial = s.text, onSave = vm::saveNow, onClose = { editing = false })
}

/** The web's note dialog: a textarea, Cancel and Save; the counter only near the limit. */
@Composable
private fun NoteSheet(s: NoteState, initial: String, onSave: (String, (Boolean) -> Unit) -> Unit, onClose: () -> Unit) {
    val c = LocalStColors.current
    var draft by rememberSaveable { mutableStateOf(initial) }
    StSheet(
        onDismissRequest = onClose,
        title = stringResource(if (initial.isEmpty()) Res.string.dashboard__daycards_addnote else Res.string.dashboard__daycards_editnote),
        testTag = "note-sheet",
        footer = {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                StButton(stringResource(Res.string.common__ui_cancel), onClose, variant = StButtonVariant.Outline)
                StButton(
                    stringResource(Res.string.common__ui_save), { onSave(draft) { ok -> if (ok) onClose() } },
                    Modifier.testTag("note-save"), loading = s.saving,
                )
            }
        },
    ) {
        StTextArea(
            value = draft,
            onValueChange = { draft = it.take(NOTE_MAX) },
            placeholder = stringResource(Res.string.dashboard__notes_placeholder),
            minHeight = 144.dp,
            fieldModifier = Modifier.testTag("note-input"),
        )
        if (noteCounterVisible(draft.length)) {
            Text(
                pluralStringResource(Res.plurals.dashboard__notes_charcount, draft.length, draft.length),
                Modifier.fillMaxWidth().testTag("note-count"),
                style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.End,
                color = if (draft.length > NOTE_WARN) c.destructiveText else c.mutedFg,
            )
        }
    }
}
