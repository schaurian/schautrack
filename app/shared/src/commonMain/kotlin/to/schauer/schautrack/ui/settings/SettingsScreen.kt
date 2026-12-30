package to.schauer.schautrack.ui.settings

import to.schauer.schautrack.resources.*
import org.jetbrains.compose.resources.StringResource
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.settings.sections.AiSection
import to.schauer.schautrack.ui.settings.sections.GoalsSection
import to.schauer.schautrack.ui.settings.sections.HelpSection
import to.schauer.schautrack.ui.settings.sections.PreferencesSection
import to.schauer.schautrack.ui.settings.sections.SavedFoodsSection
import to.schauer.schautrack.ui.settings.sections.SharingSection
import to.schauer.schautrack.ui.settings.sections.TodaySectionsSection
import to.schauer.schautrack.ui.settings.sections.TodosNotesSection
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/** The web Settings page's groups, in its order (redesign `Settings.tsx`). */
enum class SettingsGroup(val title: StringResource) {
    Goals(Res.string.settings__sections_goals),
    Preferences(Res.string.settings__sections_preferences),
    Sharing(Res.string.settings__sections_sharing),
    Ai(Res.string.settings__sections_ai),
    Help(Res.string.settings__sections_help),
}

/**
 * Settings as one grouped page, as the web shows it below lg: a sticky
 * PageHeader with the chip section nav, then the groups. Each lane owns the
 * section files placed here; the grouping follows the web (todos and notes
 * inside Goals & tracking, saved foods inside AI).
 */
@Composable
fun SettingsScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    theme: ThemeController,
    tour: TourController,
    pendingIncoming: Int,
    serverUrl: String,
    onMeChanged: (Me) -> Unit,
    onStepUp: (StepUpRequired, retry: () -> Unit) -> Unit,
    onSessionExpired: () -> Unit,
    openInBrowser: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val scroll = rememberScrollState()
    val offsets = remember { mutableStateMapOf<SettingsGroup, Int>() }
    val scope = rememberCoroutineScope()
    val active by remember { derivedStateOf { activeGroup(scroll, offsets) } }

    Column(modifier.fillMaxSize().testTag("settings-screen")) {
        PageHeader(
            stringResource(Res.string.common__nav_settings),
            description = stringResource(Res.string.settings__sections_description),
            below = {
                SectionChips(active, pendingIncoming) { g -> scope.launch { scroll.animateScrollTo(offsets[g] ?: 0) } }
            },
        )
        Column(
            Modifier.fillMaxSize().verticalScroll(scroll).padding(horizontal = 16.dp).padding(top = 16.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(40.dp),
        ) {
            for (g in SettingsGroup.entries) {
                Column(
                    Modifier.fillMaxWidth().onGloballyPositioned { offsets[g] = it.positionInParent().y.toInt() }
                        .testTag("settings-group-${g.name.lowercase()}"),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        stringResource(g.title),
                        Modifier.semantics { heading() },
                        style = MaterialTheme.typography.titleMedium.copy(fontSize = 18.sp, lineHeight = 28.sp),
                        color = LocalStColors.current.foreground,
                    )
                    for (card in SETTINGS_CARDS.getValue(g)) when (card) {
                        SettingsCardId.Goals -> GoalsSection(apis, me, nav, onMeChanged, onSessionExpired)
                        SettingsCardId.TodosNotes -> TodosNotesSection(apis, me, nav, onMeChanged, onSessionExpired)
                        SettingsCardId.TodaySections -> TodaySectionsSection(apis, me, onMeChanged, onSessionExpired)
                        SettingsCardId.SavedFoods -> SavedFoodsSection(apis, me, nav, events, onSessionExpired)
                        SettingsCardId.Preferences -> PreferencesSection(apis, me, nav, theme, onMeChanged, onSessionExpired)
                        SettingsCardId.Sharing -> SharingSection(apis, me, nav, events, onSessionExpired)
                        SettingsCardId.Ai -> AiSection(apis, me, nav, onStepUp, onSessionExpired)
                        SettingsCardId.Help -> HelpSection(apis, me, nav, tour, serverUrl, openInBrowser)
                    }
                }
            }
        }
    }
}

enum class SettingsCardId { Goals, TodosNotes, TodaySections, SavedFoods, Preferences, Sharing, Ai, Help }

/**
 * Which cards each group shows, as on the web. Saved foods sit under Goals &
 * tracking: one term, one place (review r1 #13), not an AI setting.
 */
val SETTINGS_CARDS: Map<SettingsGroup, List<SettingsCardId>> = mapOf(
    // Today page right after the todos and notes switches it shares (as on the web).
    SettingsGroup.Goals to listOf(SettingsCardId.Goals, SettingsCardId.TodosNotes, SettingsCardId.TodaySections, SettingsCardId.SavedFoods),
    SettingsGroup.Preferences to listOf(SettingsCardId.Preferences),
    SettingsGroup.Sharing to listOf(SettingsCardId.Sharing),
    SettingsGroup.Ai to listOf(SettingsCardId.Ai),
    SettingsGroup.Help to listOf(SettingsCardId.Help),
)

/** The first group whose top is at or above the scroll position (the web's in-view band, simplified). */
private fun activeGroup(scroll: ScrollState, offsets: Map<SettingsGroup, Int>): SettingsGroup {
    if (scroll.maxValue > 0 && scroll.value >= scroll.maxValue) return SettingsGroup.entries.last()
    return SettingsGroup.entries.lastOrNull { (offsets[it] ?: Int.MAX_VALUE) <= scroll.value + 1 } ?: SettingsGroup.Goals
}

/** The web's chip section nav: ghost sm buttons, the current one on `accent`; a count badge on Sharing. */
@Composable
fun SectionChips(active: SettingsGroup, pending: Int, onSelect: (SettingsGroup) -> Unit) {
    val c = LocalStColors.current
    val pendingLabel = if (pending > 0) stringResource(Res.string.common__nav_pendinglinkrequests, pending) else null
    // Wraps on a phone: a horizontally scrolled strip hid "Help & about" past the edge (review r1 #23).
    FlowRow(
        Modifier.fillMaxWidth().selectableGroup().testTag("settings-chips"),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for (g in SettingsGroup.entries) {
            val on = g == active
            val shape = RoundedCornerShape(StRadius.md)
            Row(
                Modifier.heightIn(min = StSize.control).clip(shape).background(if (on) c.accent else Color.Transparent, shape)
                    .selectable(on, role = Role.Tab) { onSelect(g) }
                    .let { m -> if (g == SettingsGroup.Sharing && pendingLabel != null) m.semantics { contentDescription = pendingLabel } else m }
                    .padding(horizontal = 12.dp)
                    .testTag("settings-chip-${g.name.lowercase()}"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    stringResource(g.title), style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Medium),
                    color = if (on) c.foreground else c.mutedFg, maxLines = 1,
                )
                if (g == SettingsGroup.Sharing && pending > 0) {
                    Box { StBadge(pending.toString(), variant = StBadgeVariant.Secondary) }
                }
            }
        }
    }
}

