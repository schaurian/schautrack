package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.stringResource
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSwitch
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize
import to.schauer.schautrack.ui.today.TodaySection

/** The web's todaySections.names.* label for a section. */
fun todaySectionName(section: TodaySection): StringResource = when (section) {
    TodaySection.Nutrition -> Res.string.settings__todaysections_names_nutrition
    TodaySection.Entries -> Res.string.settings__todaysections_names_entries
    TodaySection.Todos -> Res.string.settings__todaysections_names_todos
    TodaySection.Weight -> Res.string.settings__todaysections_names_weight
    TodaySection.Notes -> Res.string.settings__todaysections_names_notes
    TodaySection.Timeline -> Res.string.settings__todaysections_names_timeline
}

/**
 * Settings → Today page (the web's TodaySectionsSettings): the Today sections in order, each with
 * a switch (Entries has none: it is how food gets logged) and Move up / Move down buttons, so the
 * order changes without dragging, with TalkBack too. Changes save at once; Reset to default
 * restores the default order. Hidden on a server older than the setting.
 */
@Composable
fun TodaySectionsSection(
    apis: Apis,
    me: Me,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: TodaySectionsViewModel = viewModel(key = "settings-today-sections") {
        TodaySectionsViewModel(apis.me, me, onMeChanged, onSessionExpired)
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
    if (!s.available) return

    val c = LocalStColors.current
    val announcement = when (val n = s.notice) {
        is TodaySectionsNotice.Moved -> stringResource(
            Res.string.settings__todaysections_moved, stringResource(todaySectionName(n.section)), n.position.toString(), n.total.toString(),
        )
        TodaySectionsNotice.Reset -> stringResource(Res.string.settings__todaysections_resetdone)
        null -> ""
    }

    StCard(
        modifier.testTag("today-sections-card"),
        title = stringResource(Res.string.settings__todaysections_heading),
        description = stringResource(Res.string.settings__todaysections_description),
    ) {
        Column(Modifier.fillMaxWidth().testTag("today-sections-list")) {
            s.rows.forEachIndexed { i, row ->
                key(row.section) {
                    if (i > 0) StSeparator()
                    val name = stringResource(todaySectionName(row.section))
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = StSize.control).padding(vertical = 4.dp)
                            .testTag("today-section-row-${row.section.id}"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        if (row.section == TodaySection.Entries) {
                            Column(Modifier.weight(1f)) {
                                Text(name, style = MaterialTheme.typography.labelLarge, color = c.foreground)
                                Text(
                                    stringResource(Res.string.settings__todaysections_alwaysshown),
                                    style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
                                )
                            }
                        } else {
                            val show = stringResource(Res.string.settings__todaysections_show, name)
                            // Label and switch toggle together, as StSwitchRow; the move buttons stay separate.
                            Row(
                                Modifier.weight(1f).heightIn(min = StSize.control)
                                    .toggleable(row.visible, role = Role.Switch) { vm.setVisible(row.section, it) }
                                    .semantics { contentDescription = show }
                                    .testTag("today-section-switch-${row.section.id}"),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Text(name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, color = c.foreground)
                                StSwitch(row.visible, null)
                            }
                        }
                        StIconButton(
                            LucideIcons.ChevronUp,
                            stringResource(Res.string.settings__todaysections_moveup, name),
                            onClick = { vm.move(i, -1) },
                            enabled = i > 0,
                            modifier = Modifier.testTag("today-section-up-${row.section.id}"),
                        )
                        StIconButton(
                            LucideIcons.ChevronDown,
                            stringResource(Res.string.settings__todaysections_movedown, name),
                            onClick = { vm.move(i, 1) },
                            enabled = i < s.rows.lastIndex,
                            modifier = Modifier.testTag("today-section-down-${row.section.id}"),
                        )
                    }
                }
            }
        }
        // Reset, and beside it the live region TalkBack reads after a move or a reset.
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StButton(
                stringResource(Res.string.settings__todaysections_reset),
                onClick = vm::reset,
                variant = StButtonVariant.Outline,
                size = StButtonSize.Sm,
                enabled = !s.isDefault,
                modifier = Modifier.testTag("today-sections-reset"),
            )
            Text(
                announcement,
                Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite }.testTag("today-sections-status"),
                style = MaterialTheme.typography.bodySmall,
                color = c.mutedFg,
            )
        }
    }
}
