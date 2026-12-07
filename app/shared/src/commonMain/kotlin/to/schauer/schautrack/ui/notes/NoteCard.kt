package to.schauer.schautrack.ui.notes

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
 * Today's note card (L3) for [date]: autosaves; read-only for a friend
 * ([userId] non-null with [readOnly]). Today places it.
 * Shown for self when `features.notes` is on; for a friend when they share
 * notes (else "Not shared"). Saves 800 ms after the last keystroke, and at
 * once when the card leaves the screen or the app stops.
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
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { vm.flush() }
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
        events.filter { it.name == "note-change" && (it.sourceUserId == null || it.sourceUserId == viewed) }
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
    StCard(modifier.testTag("note-card")) {
        DayCardHeader(title) {
            if (s.saving) {
                Text(
                    stringResource(Res.string.dashboard__notes_savingindicator),
                    Modifier.testTag("note-saving"),
                    style = MaterialTheme.typography.bodySmall, color = c.mutedFg,
                )
            }
            if (canEdit && !s.loading) {
                Text(
                    pluralStringResource(Res.plurals.dashboard__notes_charcount, s.text.length, s.text.length),
                    Modifier.testTag("note-count"),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (s.text.length > NOTE_WARN) c.destructiveText else c.mutedFg,
                )
            }
        }
        when {
            s.loading -> StSkeleton(Modifier.fillMaxWidth().height(64.dp), RoundedCornerShape(StRadius.md))
            s.failed -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(Res.string.common__ui_errorstate_body), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                StButton(stringResource(Res.string.common__ui_errorstate_retry), onClick = vm::load, variant = StButtonVariant.Ghost, size = StButtonSize.Sm)
            }
            else -> StTextArea(
                value = s.text,
                onValueChange = vm::onTextChange,
                placeholder = if (canEdit) stringResource(Res.string.dashboard__notes_placeholder) else null,
                enabled = canEdit,
                minHeight = 80.dp,
                fieldModifier = Modifier.testTag("note-text"),
            )
        }
    }
}
