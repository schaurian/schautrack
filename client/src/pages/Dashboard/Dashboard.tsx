import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { Plus } from 'lucide-react';
import { useRequireAuth } from '@/hooks/useAuth';
import { getDashboard, getDayEntries } from '@/api/entries';
import { getWeightDay } from '@/api/weight';
import { getSettings } from '@/api/settings';
import { useDashboardStore } from '@/stores/dashboardStore';
import { MACRO_KEYS, computeMacroStatus, resolveGoalMode } from '@/lib/macros';
import { formatDay } from '@/lib/format';
import { followToday } from '@/lib/date';
import { resolveFirstDay, weekDates, weekOffsetOf } from '@/lib/weekGrid';
import { timelineMatches } from '@/lib/weekStrip';
import { useDayRollover } from '@/hooks/useDayRollover';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { shouldShowGoalPrompt } from '@/lib/goalFeedback';
import { ErrorState } from '@/components/app/ErrorState';
import { Button } from '@/components/ui/button';
import { viewLabel } from './viewLabel';
import { useDashboardParams } from './useDashboardParams';
import DayHeader from './DayHeader';
import ViewSwitcher from './ViewSwitcher';
import DashboardSkeleton from './DashboardSkeleton';
import TodayPanel from './TodayPanel';
import GoalPromptCard from './GoalPromptCard';
import AddFoodDrawer from './AddFoodDrawer';
import Timeline from './Timeline';
import EntryList from './EntryList';
import WeightRow from './WeightRow';
import PlanCard from './PlanCard';
import TodoList from './TodoList';
import NoteEditor from './NoteEditor';
import { todayOrder, wideColumns, type TodaySectionId } from './todaySections';

// The server's todayStr as of the last dashboard render; see followToday below.
let lastSeenToday: string | undefined;

const CARD = 'rounded-xl border bg-card p-4 text-card-foreground lg:p-6';

export default function Dashboard() {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const { user, isLoading: authLoading } = useRequireAuth();
  const { weekOffset, setWeekOffset } = useDashboardStore();
  const [addOpen, setAddOpen] = useState(false);
  // The Entries heading row, where the list puts its Select / Copy day buttons.
  const [entriesActions, setEntriesActions] = useState<HTMLElement | null>(null);
  // Tailwind's lg: the two-column Today.
  const wide = useMediaQuery('(min-width: 1024px)');
  // Every week drawn here (the Timeline, the day picker) starts on the
  // person's chosen weekday, else the one their locale uses (Settings →
  // First day of the week).
  const firstDay = resolveFirstDay(user?.weekStart, user?.language);
  // The server's today, kept from the last response: a past week is counted
  // from it, never from the browser's clock (the account's timezone decides).
  const [serverToday, setServerToday] = useState<string | undefined>();

  // This week needs no range: the server's default (the last 14 days) holds
  // all of it, and keeps a linked user a day behind in their timezone on the
  // card on the first day of the week. A past week asks for exactly its days.
  const week = weekOffset < 0 && serverToday ? weekDates(serverToday, firstDay, weekOffset) : null;
  const weekStart = week?.[0];
  const weekEnd = week?.[6];
  const { data: dashboard, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['dashboard', weekStart ?? 'current'],
    queryFn: () => getDashboard({ start: weekStart, end: weekEnd }),
    enabled: !!user,
    placeholderData: keepPreviousData,
  });
  useEffect(() => {
    if (dashboard?.todayStr) setServerToday(dashboard.todayStr);
  }, [dashboard?.todayStr]);

  // The day and the person shown come from the URL. ?user is honoured only for
  // self or someone in sharedViews (the server's accepted links).
  const selfId = dashboard?.user.id;
  const sharedViews = dashboard?.sharedViews;
  const sharedUserIds = useMemo(() => (sharedViews ?? []).map((v) => v.userId), [sharedViews]);
  const { date: selectedDate, userId, isSelf, setDate, setUser, setView } = useDashboardParams(dashboard?.todayStr, selfId, sharedUserIds);
  // One gate for everything that writes: your own day only. A friend's day is
  // read-only, with no Add food anywhere.
  const canEdit = isSelf;
  // Every "Add food" (header buttons, empty-day action) and the dialog hang off this.
  const canAdd = isSelf;

  // A tab left open across midnight: follow the day only when the user was on
  // today (an omitted ?date already does; this covers an explicit one).
  // lastSeenToday is module-level so it also covers leaving and coming back.
  const todayStr = dashboard?.todayStr;
  useDayRollover(dashboard?.timeZone, () => {
    void refetch();
  });
  useEffect(() => {
    if (!todayStr || !selectedDate) return;
    const next = followToday(selectedDate, lastSeenToday, todayStr);
    lastSeenToday = todayStr;
    if (next !== selectedDate) setDate(next);
  }, [todayStr, selectedDate, setDate]);

  // The Timeline follows the selected day: picking a day in another week (the
  // day header's arrows, the calendar, a shared link) shows that week. Only a
  // change of day moves it, so browsing weeks with ‹ › leaves the day alone.
  const followedDay = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (!todayStr || !selectedDate || selectedDate === followedDay.current) return;
    followedDay.current = selectedDate;
    if (selectedDate <= todayStr) setWeekOffset(weekOffsetOf(selectedDate, todayStr, firstDay));
  }, [selectedDate, todayStr, firstDay, setWeekOffset]);

  const activeView = sharedViews?.find((v) => v.userId === userId);
  // Self-view always shows everything; a friend view shows only shared categories.
  const showCat = (cat: 'nutrition' | 'weight' | 'todos' | 'notes') => canEdit || !!activeView?.shares?.[cat];

  // keepPreviousData keeps the last day's rows on screen while the next day
  // loads (no flash of an empty list), but they belong to the OLD day: with
  // isPlaceholderData they are shown dimmed and `inert` (no clicks, no focus;
  // the layout does not change), or a delete on a slow network hit the previous
  // day's entry (sweep WEB-4). Same for the weight card.
  const dayQuery = useQuery({
    queryKey: ['day-entries', userId, selectedDate],
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- `enabled` below gates this queryFn on userId being set
    queryFn: () => getDayEntries(userId!, selectedDate),
    enabled: !!userId && !!selectedDate,
    placeholderData: keepPreviousData,
  });
  const { data: dayData, isPlaceholderData: entriesStale } = dayQuery;

  const weightQuery = useQuery({
    queryKey: ['weight', userId, selectedDate],
    queryFn: () => getWeightDay(selectedDate, userId),
    enabled: !!userId && !!selectedDate,
    placeholderData: keepPreviousData,
  });
  const { data: weightData, isPlaceholderData: weightStale } = weightQuery;

  // A day that cannot load: offline (TanStack pauses the query, so the
  // placeholder above would stay forever) or failed. Dimmed old rows are fine
  // for the moment a fetch takes, not as the answer: the ring and totals are
  // summed from them, and showed the previous day's numbers under the new
  // date. Such a day shows ErrorState instead; the header still pages.
  const cannotLoad = (q: { data: unknown; isPlaceholderData: boolean; isError: boolean; fetchStatus: string }) =>
    (q.data === undefined || q.isPlaceholderData) && (q.isError || q.fetchStatus === 'paused');
  const dayUnavailable = cannotLoad(dayQuery);
  const weightUnavailable = cannotLoad(weightQuery);

  // A friend's macros: only the ones they track travel with their entries.
  // The link list says which those are; until it has loaded, nothing is drawn.
  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
    enabled: !!user && !isSelf,
  });
  // Overdue and "today" for todos are the todo owner's: a friend's 19:00 todo
  // is not overdue at 19:01 in your zone (CLAUDE.md: linked data uses the
  // creator's timezone; sweep WEB-13). Their zone travels with the link list,
  // so a friend's todos wait for it rather than borrowing yours.
  const viewTimezone = isSelf
    ? (dashboard?.timeZone || 'UTC')
    : settings ? (settings.acceptedLinks?.find((l) => l.userId === userId)?.timezone || 'UTC') : null;

  const sharedMacros = useMemo(() => {
    if (isSelf) return undefined;
    if (!settings) return null;
    const link = settings.acceptedLinks?.find((l) => l.userId === userId);
    const enabled = link?.macros_enabled ?? {};
    return Object.keys(enabled).filter((k) => enabled[k] === true);
  }, [isSelf, settings, userId]);

  // eslint-disable-next-line react-hooks/preserve-manual-memoization -- deps are optional-chained subpaths, finer-grained than the compiler can verify
  const selectedTotal = useMemo(() => {
    if (!dayData?.entries) return dashboard?.todayTotal ?? 0;
    return dayData.entries.reduce((sum, e) => sum + (e.amount || 0), 0);
  }, [dayData?.entries, dashboard?.todayTotal]);

  // eslint-disable-next-line react-hooks/preserve-manual-memoization -- same: optional-chained deps
  const selectedMacroTotals = useMemo(() => {
    if (!dayData?.entries) return dashboard?.todayMacroTotals ?? {};
    const totals: Record<string, number> = {};
    for (const e of dayData.entries) {
      if (e.macros) {
        for (const [key, val] of Object.entries(e.macros)) {
          if (val != null) totals[key] = (totals[key] || 0) + val;
        }
      }
    }
    return totals;
  }, [dayData?.entries, dashboard?.todayMacroTotals]);

  // The macros drawn are the VIEWED account's: yours on your day, the ones a
  // friend tracks (and shares) on theirs. The viewer's own set put a "Not
  // shared" chip on every macro the friend simply does not track, and hid the
  // friend's macros the viewer does not track.
  const viewMacros = useMemo<string[]>(
    () => (isSelf ? (dashboard?.enabledMacros ?? []) : MACRO_KEYS.filter((k) => sharedMacros?.includes(k))),
    [isSelf, dashboard?.enabledMacros, sharedMacros],
  );

  // The ring measures the VIEWED account against its own goal: a friend's day
  // uses the goal and threshold their link carries (as the apps do), never yours.
  // Their macro goals do not travel with the link, so a friend's bars have none.
  const viewGoal = isSelf ? (dashboard?.dailyGoal ?? null) : (activeView?.dailyGoal ?? null);
  const viewThreshold = isSelf ? dashboard?.user.goalThreshold : activeView?.goalThreshold;
  const viewMacroGoals = useMemo(() => (isSelf ? (dashboard?.macroGoals ?? {}) : {}), [isSelf, dashboard?.macroGoals]);
  // A friend's calorie goal is judged in their own mode: the server resolves it
  // onto every day of their timeline row. A fixed 'limit' judged a friend's
  // calorie target as a limit.
  const viewCalorieMode = isSelf
    ? resolveGoalMode('calories', dashboard?.macroModes?.calories)
    : resolveGoalMode('calories', activeView?.dailyStats?.flatMap((d) => d.goals ?? []).find((g) => g.metric === 'calories')?.mode);

  // The viewed account's today is still running: it is judged only once its
  // outcome is settled (computeMacroStatus). A friend's today is their own date.
  const viewToday = (isSelf ? dashboard?.todayStr : activeView?.todayStr) ?? dashboard?.todayStr ?? '';
  const dayOver = selectedDate < viewToday;
  // A finished day with nothing logged was not "on goal": it stays neutral
  // and says so, as its week-strip ring does (weekStrip RING_STATUS 'zero').
  const nothingLogged = dayOver && !!dayData?.entries && dayData.entries.length === 0;
  const judged = dayOver && !nothingLogged;

  const selectedCalorieStatus = useMemo(() => {
    if (!dashboard) return { statusClass: '', statusText: '' };
    return computeMacroStatus(selectedTotal, viewGoal, viewCalorieMode, viewThreshold ?? 0, judged);
  }, [selectedTotal, dashboard, viewGoal, viewThreshold, viewCalorieMode, judged]);

  const selectedMacroStatuses = useMemo(() => {
    if (!dashboard) return {};
    const statuses: Record<string, { statusClass: string; statusText: string }> = {};
    for (const key of viewMacros) {
      const total = selectedMacroTotals[key] || 0;
      const goal = viewMacroGoals[key] ?? null;
      statuses[key] = computeMacroStatus(total, goal, resolveGoalMode(key, dashboard.macroModes?.[key]), dashboard.user.goalThreshold, judged);
    }
    return statuses;
  }, [selectedMacroTotals, dashboard, viewMacros, viewMacroGoals, judged]);

  if (isError && !dashboard) {
    return <ErrorState error={error} onRetry={() => refetch()} retrying={isFetching} />;
  }

  if (authLoading || isLoading || !dashboard || !selectedDate) {
    return <DashboardSkeleton />;
  }

  const openAdd = canAdd ? () => setAddOpen(true) : undefined;
  const viewName = activeView ? viewLabel(activeView, t) : t('store.you');
  const entries = dayData?.entries ?? [];
  const entriesLoaded = !!dayData;

  // Each section by its stable id (todaySections.ts). The page renders them in
  // the user's order (Settings -> Today page; the default order without one):
  // one column on a phone, and from lg up each column keeps that order for the
  // sections assigned to it. A section the viewed account does not share
  // renders nothing.
  const sections: Record<TodaySectionId, () => ReactNode> = {
    nutrition: () => {
      if (!showCat('nutrition')) return null;
      if (dayUnavailable) {
        return (
          <div data-testid="day-unavailable">
            <ErrorState
              error={dayQuery.error}
              onRetry={() => {
                void dayQuery.refetch();
                void weightQuery.refetch();
              }}
              retrying={dayQuery.isFetching}
            />
          </div>
        );
      }
      return (
        <TodayPanel
          dailyGoal={viewGoal}
          todayTotal={selectedTotal}
          caloriesEnabled={dashboard.caloriesEnabled}
          calorieStatus={selectedCalorieStatus}
          enabledMacros={viewMacros}
          macroGoals={viewMacroGoals}
          todayMacroTotals={selectedMacroTotals}
          macroStatuses={selectedMacroStatuses}
          macroModes={dashboard.macroModes}
          showDeltas={canEdit}
          nothingLogged={nothingLogged}
          sharedMacros={sharedMacros}
        />
      );
    },

    entries: () => showCat('nutrition') && !dayUnavailable && (
      <section aria-labelledby="entries-heading" className={CARD}>
        {/* One row: title, the day, and the list's Select / Copy day buttons
            (EntryList portals them into the slot), wrapping only when a
            narrow card cannot hold all three. */}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h2 id="entries-heading" tabIndex={-1} className="flex items-baseline gap-2 text-base font-semibold outline-none">
            {t('dashboard.entriesSectionTitle')}
            {entries.length > 0 && <span className="text-sm font-normal text-muted-foreground tabular-nums">{entries.length}</span>}
          </h2>
          <span className="ml-auto min-w-0 truncate text-sm text-muted-foreground">
            {t('dashboard.entriesDateAndLabel', { date: formatDay(selectedDate, 'short'), label: viewName })}
          </span>
          <div
            ref={setEntriesActions}
            data-testid="entries-actions"
            className="ml-auto flex flex-wrap justify-end gap-2 empty:hidden"
            inert={entriesStale || undefined}
          />
        </div>
        {entriesLoaded && entries.length === 0 ? (
          // A day with nothing on it is one line, not a hero block: it used to
          // be twice as tall as a card with one entry (owner, 2026-12-30).
          canAdd ? (
            <div data-testid="entries-empty" className="mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
              <p className="text-sm text-muted-foreground">{t('emptyDay.title')}</p>
              <Button variant="outline" onClick={() => setAddOpen(true)}>
                <Plus aria-hidden="true" />
                {t('emptyDay.action')}
              </Button>
            </div>
          ) : (
            <p data-testid="entries-empty" className="mt-3 text-sm text-muted-foreground">{t('emptyDay.friend', { name: viewName })}</p>
          )
        ) : (
          <div inert={entriesStale || undefined} aria-busy={entriesStale || undefined} className={cn(entriesStale && 'opacity-60')} data-stale={entriesStale || undefined}>
          <EntryList
            entries={entries}
            date={selectedDate}
            canEdit={canEdit}
            enabledMacros={viewMacros}
            caloriesEnabled={dashboard.caloriesEnabled}
            autoCalcCalories={dashboard.autoCalcCalories}
            headingId="entries-heading"
            todayStr={canEdit ? dashboard.todayStr : undefined}
            actionsTarget={entriesActions}
            // The copies are on the target day: open it, so the result is in view.
            onCopied={(d) => { if (d !== selectedDate) setDate(d); }}
          />
          </div>
        )}
      </section>
    ),

    todos: () => userId && showCat('todos') && viewTimezone && (
      <TodoList date={selectedDate} userId={userId} canEdit={canEdit} timezone={viewTimezone} />
    ),

    // The day's weight and the weight goal it moves, as one group with nothing
    // between them. The goal is your own (Plan), so a friend's day has the row only.
    weight: () => showCat('weight') && (
      <>
        {weightUnavailable && !(dayUnavailable && showCat('nutrition')) && (
          <ErrorState error={weightQuery.error} onRetry={() => void weightQuery.refetch()} retrying={weightQuery.isFetching} />
        )}
        {/* The day's ErrorState already says this day did not load. */}
        {!weightUnavailable && (
          <div data-testid="weight-row-wrap" inert={weightStale || undefined} aria-busy={weightStale || undefined} className={cn(weightStale && 'opacity-60')} data-stale={weightStale || undefined}>
            <WeightRow
              weightEntry={weightData?.entry || null}
              lastWeightEntry={weightData?.lastWeight || null}
              // The day's owner's unit: a linked friend's lb reading is not kg
              // because the viewer uses kg.
              weightUnit={weightData?.weightUnit || dashboard.weightUnit}
              canEdit={canEdit}
              selectedDate={selectedDate}
              bodyFatEnabled={!!user?.bodyFatEnabled}
            />
          </div>
        )}
        {canEdit && <PlanCard weightUnit={dashboard.weightUnit} />}
      </>
    ),

    notes: () => userId && showCat('notes') && <NoteEditor date={selectedDate} userId={userId} canEdit={canEdit} />,

    timeline: () => (
      <Timeline
        sharedViews={dashboard.sharedViews}
        firstDay={firstDay}
        weekOffset={weekOffset}
        onWeekChange={setWeekOffset}
        // keepPreviousData leaves the last week's stats in place while the
        // next one loads; they must not be drawn under the new week's dates.
        loading={!timelineMatches(dashboard.range, weekOffset < 0 ? weekDates(dashboard.todayStr, firstDay, weekOffset)[0] : undefined, dashboard.todayStr)}
        todayStr={dashboard.todayStr}
        selectedDate={selectedDate}
        viewedUserId={userId}
        onPick={setView}
        onSelectUser={setUser}
        // A ring already picks the day; on a phone its entries are far
        // above the Timeline, so "Open day" takes you (and focus) there.
        onOpenDay={() => {
          const heading = document.getElementById('entries-heading');
          heading?.scrollIntoView?.({ block: 'start' });
          heading?.focus({ preventScroll: true });
        }}
      />
    ),
  };

  // `contents`: the wrapper only names the section (data-section); its cards
  // stay direct flex children of the column, so the column's gap spaces them
  // and an empty section adds no gap.
  const renderSections = (ids: readonly TodaySectionId[]) =>
    ids.map((id) => (
      <div key={id} data-section={id} className="contents">
        {sections[id]()}
      </div>
    ));

  // The viewer's own order and visibility, on a friend's day too (todayOrder).
  const order = todayOrder(user?.todaySections, isSelf);
  const columns = wideColumns(order);
  // With nothing left for the side column (todos and the timeline hidden) the
  // main one takes the full width rather than 7 of 12 next to a blank.
  const twoColumns = columns.main.length > 0 && columns.side.length > 0;
  const COLUMN = 'flex min-w-0 flex-col gap-4 lg:gap-6';

  return (
    <div className="flex flex-col gap-4 lg:gap-6">
      <DayHeader date={selectedDate} todayStr={dashboard.todayStr} firstDay={firstDay} setDate={setDate} onAddFood={openAdd}>
        {selfId !== undefined && userId !== undefined && (
          <ViewSwitcher sharedViews={dashboard.sharedViews} selfId={selfId} userId={userId} isSelf={isSelf} setUser={setUser} />
        )}
      </DayHeader>

      {shouldShowGoalPrompt({ canEdit, caloriesEnabled: dashboard.caloriesEnabled, dailyGoal: dashboard.dailyGoal }) && (
        <GoalPromptCard userId={dashboard.user.id} />
      )}

      {/* Real DOM order follows what is seen (never CSS `order`), so the tab
          order matches the layout at either width. */}
      <div className="grid gap-4 lg:grid-cols-12 lg:items-start lg:gap-6" data-testid="today-grid">
        {wide && twoColumns ? (
          <>
            <div className={cn(COLUMN, 'lg:col-span-7')} data-column="main">{renderSections(columns.main)}</div>
            <div className={cn(COLUMN, 'lg:col-span-5')} data-column="side">{renderSections(columns.side)}</div>
          </>
        ) : (
          <div className={cn(COLUMN, 'lg:col-span-12')} data-column="single">{renderSections(order)}</div>
        )}
      </div>

      {/* One add-food flow at every width: the header's Add food button (below
          lg in the row under the title, at lg beside the date). No floating
          button: over the scrolling page it always covered some card's control.
          Only for your own day. */}
      {canAdd && (
        <>
          <AddFoodDrawer
            open={addOpen}
            onOpenChange={setAddOpen}
            selectedDate={selectedDate}
            maxDate={dashboard.todayStr}
            config={dashboard}
            onTracked={() => {
              setAddOpen(false);
              // Refresh locally as well as via the entry-change SSE echo, which
              // only reaches this tab when the write and the open stream hit the
              // same instance. TanStack dedupes the two when they land together.
              queryClient.invalidateQueries({ queryKey: ['dashboard'] });
              queryClient.invalidateQueries({ queryKey: ['day-entries'] });
            }}
          />
        </>
      )}
    </div>
  );
}
