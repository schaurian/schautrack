package to.schauer.schautrack.ui.today

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.addfood.rememberSaveEntryAsFood
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.notes.NoteCard
import to.schauer.schautrack.ui.plan.GoalPromptCard
import to.schauer.schautrack.ui.plan.PlanCard
import to.schauer.schautrack.ui.shell.AddFoodOverlay
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.Tab
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize
import to.schauer.schautrack.ui.todos.TodosCard

/**
 * The Today tab (L1), laid out as the redesigned web Today on a phone: header
 * with the `‹ date ›` control and the view switcher, goal prompt, summary,
 * entries, todos, weight, note, timeline (collapsed), weight goal. The FAB
 * opens Add food with `nav.open(AddFoodOverlay(day))`, only on your own day.
 *
 * [viewModel] is a parameter so tests can hand in one they drive.
 */
@Composable
fun TodayScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    tour: TourController,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
    viewModel: TodayViewModel = viewModel(key = "today-${me.user.id}") { TodayViewModel(apis, me) },
) {
    val vm = viewModel
    SideEffect { vm.onMeChanged = onMeChanged }
    LaunchedEffect(vm) { vm.watch(events) }
    LaunchedEffect(me) { vm.setMe(me) }

    // Add food closes → refetch (the SSE echo alone can miss, as the web notes).
    var addWasOpen by remember { mutableStateOf(false) }
    val overlay = nav.overlay
    LaunchedEffect(overlay) {
        if (overlay is AddFoodOverlay) addWasOpen = true
        else if (addWasOpen) {
            addWasOpen = false
            vm.refreshDay()
            vm.refreshTimeline()
        }
    }

    val s by vm.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val saveAsFood = rememberSaveEntryAsFood(apis) { nav.select(Tab.Settings) }

    NoticeToasts(s, vm)

    val openAdd = { nav.open(AddFoodOverlay(s.selected.toString())) }
    val viewName = s.viewedLink?.displayName ?: stringResource(Res.string.dashboard__viewswitcher_you)

    Box(modifier.fillMaxSize().testTag("today-screen")) {
        Column(Modifier.fillMaxSize()) {
            DayHeader(s, vm)
            if (!s.loaded) {
                PageSkeleton(PageSkeletonVariant.Dashboard)
                return@Column
            }
            // The web's Dashboard (`isError && !dashboard`): a day that failed to load and has nothing to show is the error state.
            if (s.error != null && s.entries.isEmpty()) {
                Box(Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.TopCenter) {
                    ErrorState(onRetry = vm::retryDay, detail = s.error, retrying = !s.entriesLoaded)
                }
                return@Column
            }
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp).padding(bottom = 72.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                if (shouldShowGoalPrompt(s.canEdit, s.caloriesEnabled, s.calorieGoal)) {
                    GoalPromptCard(apis, s.me, nav, onSetGoals = { nav.select(Tab.Settings) })
                }
                if (s.showsNutrition) {
                    TodayPanel(s, onOpenSettings = { nav.select(Tab.Settings) })
                    EntriesCard(
                        s, viewName,
                        onAdd = openAdd,
                        onDelete = vm::deleteEntry,
                        onUpdate = vm::updateEntry,
                        onSaveAsFood = { e -> scope.launch { saveAsFood(e) } },
                    )
                } else {
                    NotSharedCard(stringResource(Res.string.dashboard__dashboard_entriessectiontitle), "entries")
                }
                if (s.showsTodos) {
                    if (s.canEdit && s.me.features.todos || !s.canEdit) {
                        TodosCard(apis, s.me, nav, s.selected, s.viewUserId, readOnly = !s.canEdit, events)
                    }
                } else NotSharedCard(stringResource(Res.string.dashboard__todos_sectiontitle), "todos")
                if (s.showsWeight) {
                    WeightCard(s, vm)
                } else NotSharedCard(stringResource(Res.string.dashboard__weight_sectiontitle), "weight")
                if (s.showsNotes) {
                    if (s.canEdit && s.me.features.notes || !s.canEdit) {
                        NoteCard(apis, s.me, nav, s.selected, s.viewUserId, readOnly = !s.canEdit, events)
                    }
                } else NotSharedCard(stringResource(Res.string.dashboard__notes_sectiontitle), "notes")
                Timeline(s, vm)
                if (s.canEdit) PlanCard(apis, s.me, nav, onOpenPlan = { nav.select(Tab.Plan) })
            }
        }
        if (s.canEdit && s.loaded) {
            Fab(stringResource(Res.string.dashboard__entries_addfood), openAdd, Modifier.align(Alignment.BottomEnd).padding(16.dp))
        }
    }

    val requested by tour.requested.collectAsStateWithLifecycle()
    if (s.loaded && ((!s.me.user.onboardingCompleted && !s.tourDismissed) || requested)) {
        WelcomeTour(
            me = s.me,
            onClose = {
                vm.finishTour()
                tour.done()
            },
            onSetGoal = {
                vm.finishTour()
                tour.done()
                nav.select(Tab.Settings)
            },
        )
    }
}

@Composable
private fun NoticeToasts(s: TodayState, vm: TodayViewModel) {
    val toasts = LocalStToastState.current
    val msg = s.notice?.let { n ->
        when (n) {
            TodayNotice.EntryDeleted -> stringResource(Res.string.dashboard__entries_toastdeleted)
            TodayNotice.DeleteFailed -> stringResource(Res.string.dashboard__entries_toastdeletefailed)
            TodayNotice.RestoreFailed -> stringResource(Res.string.dashboard__entries_toastrestorefailed)
            TodayNotice.UpdateFailed -> stringResource(Res.string.dashboard__entries_toastupdatefailed)
            TodayNotice.WeightSaved -> stringResource(Res.string.dashboard__weight_toasttracked)
            TodayNotice.WeightSaveFailed -> stringResource(Res.string.dashboard__weight_toastsavefailed)
            TodayNotice.BodyFatCleared -> stringResource(Res.string.dashboard__weight_toastbodyfatcleared)
            TodayNotice.BodyFatInvalid -> stringResource(Res.string.dashboard__weight_toastbodyfatinvalid, MAX_BODY_FAT_PCT.toInt().toString())
            TodayNotice.WeightDeleted -> null
            TodayNotice.WeightDeleteFailed -> stringResource(Res.string.dashboard__weight_toastdeletefailed)
        }
    }
    val undo = stringResource(Res.string.dashboard__entries_undolabel)
    LaunchedEffect(s.noticeSeq) {
        val n = s.notice ?: return@LaunchedEffect
        if (msg != null) {
            if (n == TodayNotice.EntryDeleted) toasts.show(msg, undo, onAction = vm::undoDelete)
            else toasts.show(msg)
        }
        vm.noticeShown()
    }
}

/** Header: title "Today", `‹ date ›`, and below it the view switcher and "Back to today". */
@Composable
private fun DayHeader(s: TodayState, vm: TodayViewModel) {
    val c = LocalStColors.current
    var picking by rememberSaveable { mutableStateOf(false) }
    val label = if (s.isToday) stringResource(Res.string.dashboard__dashboard_todaylabel) else formatDayShort(s.selected)
    val hasSwitcher = s.links.isNotEmpty()
    PageHeader(
        title = stringResource(Res.string.common__nav_today),
        actions = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StIconButton(LucideIcons.ChevronLeft, stringResource(Res.string.dashboard__dayheader_previousday), vm::previousDay, Modifier.testTag("day-prev"))
                val pickLabel = stringResource(Res.string.dashboard__dayheader_pickdate, label)
                StButton(
                    onClick = { picking = true },
                    variant = StButtonVariant.Ghost,
                    size = StButtonSize.Sm,
                    modifier = Modifier.testTag("day-picker-trigger").semantics { contentDescription = pickLabel },
                ) {
                    Icon(LucideIcons.CalendarDays, null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
                    Text(label, style = MaterialTheme.typography.labelLarge.copy(fontFeatureSettings = "tnum"))
                }
                StIconButton(
                    LucideIcons.ChevronRight, stringResource(Res.string.dashboard__dayheader_nextday), vm::nextDay,
                    Modifier.testTag("day-next"), enabled = s.selected < s.today,
                )
            }
        },
        below = if (hasSwitcher || !s.isToday) {
            {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    itemVerticalAlignment = Alignment.CenterVertically,
                ) {
                    if (hasSwitcher) ViewSwitcher(s, vm)
                    if (!s.isToday) {
                        StButton(
                            stringResource(Res.string.dashboard__dayheader_backtotoday), vm::backToToday,
                            variant = StButtonVariant.Ghost, size = StButtonSize.Sm, modifier = Modifier.testTag("back-to-today"),
                        )
                    }
                }
            }
        } else null,
    )
    if (picking) {
        DayPickerDialog(
            initial = s.selected, max = s.today,
            onPick = { d -> picking = false; vm.selectDay(d) },
            onDismiss = { picking = false },
        )
    }
}

/** "Whose day": you plus each linked account; a linked day adds "Read-only" and "Back to me". */
@Composable
private fun ViewSwitcher(s: TodayState, vm: TodayViewModel) {
    val you = stringResource(Res.string.dashboard__viewswitcher_you)
    val options = listOf(SELF to you) + s.links.map { it.userId to it.displayName }
    StSelect(
        value = s.viewUserId ?: SELF,
        options = options,
        onSelect = { id -> vm.selectUser(id.takeIf { it != SELF }) },
        modifier = Modifier.widthIn(min = 128.dp, max = 224.dp),
        testTag = "view-switcher",
    )
    if (!s.canEdit) {
        StBadge(stringResource(Res.string.dashboard__viewswitcher_readonly), Modifier.testTag("read-only-badge"), variant = StBadgeVariant.Outline)
        StButton(
            stringResource(Res.string.dashboard__viewswitcher_backtome), { vm.selectUser(null) },
            variant = StButtonVariant.Ghost, size = StButtonSize.Sm, modifier = Modifier.testTag("back-to-me"),
        )
    }
}

private const val SELF = -1L

/** A category the linked account does not share with you. */
@Composable
fun NotSharedCard(title: String, key: String) {
    val c = LocalStColors.current
    StCard(Modifier.testTag("not-shared-$key")) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = c.cardFg)
            Text(stringResource(Res.string.common__ui_notshared), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        }
    }
}

/** The 56dp FAB (web: size-14, rounded-2xl, primary). */
@Composable
private fun Fab(label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    Button(
        onClick = onClick,
        modifier = modifier.size(StSize.fab).testTag("add-entry").semantics { contentDescription = label },
        shape = RoundedCornerShape(StRadius.fab),
        colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.primaryFg),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp),
        elevation = ButtonDefaults.buttonElevation(defaultElevation = 6.dp, pressedElevation = 2.dp),
    ) {
        Icon(LucideIcons.Plus, contentDescription = null, modifier = Modifier.size(24.dp))
    }
}

/** A thin muted rule, used between list rows. */
@Composable
fun RowDivider() {
    Box(Modifier.fillMaxWidth().height(1.dp).background(LocalStColors.current.border))
}
