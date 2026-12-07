package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSwitchRow
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.todos.DayFeature
import to.schauer.schautrack.ui.todos.TodoManager
import to.schauer.schautrack.ui.todos.TodosNotesSettingsViewModel

/**
 * Settings → todos and notes (L3): the on/off switches and todo definitions. The web shows it inside Goals & tracking.
 * Two cards as the web's TodoSettings / NoteSettings (heading, switch, the
 * description while on); the todos card also holds the definitions
 * (the web's TodoManager) while todos are on.
 */
@Composable
fun TodosNotesSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: TodosNotesSettingsViewModel = viewModel(key = "settings-todos-notes") {
        TodosNotesSettingsViewModel(apis.me, me, onMeChanged, onSessionExpired)
    }
    val s by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(me) { vm.sync(me) }
    val toasts = LocalStToastState.current
    val toastText = s.toast?.let { stringResource(it) }
    LaunchedEffect(toastText) {
        if (toastText != null) {
            toasts.show(toastText)
            vm.consumeToast()
        }
    }

    Column(modifier.fillMaxWidth().testTag("settings-todos-notes"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        StCard(Modifier.testTag("todo-settings-card")) {
            StSwitchRow(
                label = stringResource(Res.string.settings__todo_heading),
                checked = s.todos,
                onCheckedChange = { vm.set(DayFeature.Todos, it) },
                description = if (s.todos) stringResource(Res.string.settings__todo_description) else null,
                enabled = s.toggling == null,
                testTag = "settings-todos-switch",
            )
            if (s.todos) {
                StSeparator()
                TodoManager(apis, onChanged = {}, onSessionExpired = onSessionExpired, key = "todo-manager-settings")
            }
        }
        StCard(Modifier.testTag("note-settings-card")) {
            StSwitchRow(
                label = stringResource(Res.string.settings__note_heading),
                checked = s.notes,
                onCheckedChange = { vm.set(DayFeature.Notes, it) },
                description = if (s.notes) stringResource(Res.string.settings__note_description) else null,
                enabled = s.toggling == null,
                testTag = "settings-notes-switch",
            )
        }
    }
}
