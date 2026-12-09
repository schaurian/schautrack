import { useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Plus, UtensilsCrossed } from 'lucide-react';
import { useRequireAuth } from '@/hooks/useAuth';
import { getDashboard, getDayEntries } from '@/api/entries';
import { getWeightDay } from '@/api/weight';
import { getSettings } from '@/api/settings';
import { useDashboardStore } from '@/stores/dashboardStore';
import { computeMacroStatus } from '@/lib/macros';
import { formatDay } from '@/lib/format';
import { followToday } from '@/lib/date';
import { useDayRollover } from '@/hooks/useDayRollover';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { shouldShowGoalPrompt } from '@/lib/goalFeedback';
import { EmptyState } from '@/components/app/EmptyState';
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

// The server's todayStr as of the last dashboard render; see followToday below.
let lastSeenToday: string | undefined;

const CARD = 'rounded-xl border bg-card p-4 text-card-foreground lg:p-6';

export default function Dashboard() {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const { user, isLoading: authLoading } = useRequireAuth();
  const { rangePreset, rangeStart, rangeEnd } = useDashboardStore();
  const [addOpen, setAddOpen] = useState(false);
  // Tailwind's lg: the two-column Today.
  const wide = useMediaQuery('(min-width: 1024px)');

  const { data: dashboard, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['dashboard', rangePreset, rangeStart, rangeEnd],
    queryFn: () => getDashboard({
      range: rangePreset || undefined,
      start: rangeStart || undefined,
      end: rangeEnd || undefined,
    }),
    enabled: !!user,
    placeholderData: keepPreviousData,
  });

  // The day and the person shown come from the URL. ?user is honoured only for
  // self or someone in sharedViews (the server's accepted links).
  const selfId = dashboard?.user.id;
  const sharedViews = dashboard?.sharedViews;
  const sharedUserIds = useMemo(() => (sharedViews ?? []).map((v) => v.userId), [sharedViews]);
  const { date: selectedDate, userId, isSelf, setDate, setUser, setView } = useDashboardParams(dashboard?.todayStr, selfId, sharedUserIds);
  // One gate for everything that writes: your own day only. A friend's day is
  // read-only, with no Add food anywhere.
  const canEdit = isSelf;
  // Every "Add food" (FAB, header button, empty-day action) and the dialog hang off this.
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

  const activeView = sharedViews?.find((v) => v.userId === userId);
  // Self-view always shows everything; a friend view shows only shared categories.
  const showCat = (cat: 'nutrition' | 'weight' | 'todos' | 'notes') => canEdit || !!activeView?.shares?.[cat];

  const { data: dayData } = useQuery({
    queryKey: ['day-entries', userId, selectedDate],
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- `enabled` below gates this queryFn on userId being set
    queryFn: () => getDayEntries(userId!, selectedDate),
    enabled: !!userId && !!selectedDate,
    placeholderData: keepPreviousData,
  });

  const { data: weightData } = useQuery({
    queryKey: ['weight', userId, selectedDate],
    queryFn: () => getWeightDay(selectedDate, userId),
    enabled: !!userId && !!selectedDate,
    placeholderData: keepPreviousData,
  });

  // A friend's macros: only the ones they track travel with their entries.
  // The link list says which those are; until it has loaded, nothing is drawn.
  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
    enabled: !!user && !isSelf,
  });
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

  // The ring measures the VIEWED account against its own goal: a friend's day
  // uses the goal and threshold their link carries (as the apps do), never yours.
  // Their macro goals do not travel with the link, so a friend's bars have none.
  const viewGoal = isSelf ? (dashboard?.dailyGoal ?? null) : (activeView?.dailyGoal ?? null);
  const viewThreshold = isSelf ? dashboard?.user.goalThreshold : activeView?.goalThreshold;
  const viewMacroGoals = useMemo(() => (isSelf ? (dashboard?.macroGoals ?? {}) : {}), [isSelf, dashboard?.macroGoals]);

  // The viewed account's today is still running: it is judged only once its
  // outcome is settled (computeMacroStatus). A friend's today is their own date.
  const viewToday = (isSelf ? dashboard?.todayStr : activeView?.todayStr) ?? dashboard?.todayStr ?? '';
  const dayOver = selectedDate < viewToday;

  const selectedCalorieStatus = useMemo(() => {
    if (!dashboard) return { statusClass: '', statusText: '' };
    return computeMacroStatus(selectedTotal, viewGoal, isSelf ? dashboard.macroModes?.calories || 'limit' : 'limit', viewThreshold ?? 0, dayOver);
  }, [selectedTotal, dashboard, viewGoal, viewThreshold, isSelf, dayOver]);

  const selectedMacroStatuses = useMemo(() => {
    if (!dashboard) return {};
    const statuses: Record<string, { statusClass: string; statusText: string }> = {};
    for (const key of dashboard.enabledMacros) {
      const total = selectedMacroTotals[key] || 0;
      const goal = viewMacroGoals[key] ?? null;
      statuses[key] = computeMacroStatus(total, goal, dashboard.macroModes?.[key] || 'limit', dashboard.user.goalThreshold, dayOver);
    }
    return statuses;
  }, [selectedMacroTotals, dashboard, viewMacroGoals, dayOver]);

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

  // Weight and the note sit under Entries on desktop, so the left column
  // does not end in empty space while the right one runs on; on a phone they
  // keep the apps' order, after Todos (design review r1 #19).
  const dayCards = (
    <>
      {showCat('weight') && (
        <WeightRow
          weightEntry={weightData?.entry || null}
          lastWeightEntry={weightData?.lastWeight || null}
          weightUnit={dashboard.weightUnit}
          canEdit={canEdit}
          selectedDate={selectedDate}
          bodyFatEnabled={!!user?.bodyFatEnabled}
        />
      )}

      {userId && showCat('notes') && <NoteEditor date={selectedDate} userId={userId} canEdit={canEdit} />}
    </>
  );

  return (
    <div className="flex flex-col gap-4 lg:gap-6">
      <DayHeader date={selectedDate} todayStr={dashboard.todayStr} setDate={setDate} onAddFood={openAdd}>
        {selfId !== undefined && userId !== undefined && (
          <ViewSwitcher sharedViews={dashboard.sharedViews} selfId={selfId} userId={userId} isSelf={isSelf} setUser={setUser} />
        )}
      </DayHeader>

      {shouldShowGoalPrompt({ canEdit, caloriesEnabled: dashboard.caloriesEnabled, dailyGoal: dashboard.dailyGoal }) && (
        <GoalPromptCard userId={dashboard.user.id} />
      )}

      <div className="grid gap-4 lg:grid-cols-12 lg:items-start lg:gap-6" data-testid="today-grid">
        <div className="flex min-w-0 flex-col gap-4 lg:col-span-7 lg:gap-6">
          {showCat('nutrition') && (
            <TodayPanel
              dailyGoal={viewGoal}
              todayTotal={selectedTotal}
              caloriesEnabled={dashboard.caloriesEnabled}
              calorieStatus={selectedCalorieStatus}
              enabledMacros={dashboard.enabledMacros}
              macroGoals={viewMacroGoals}
              todayMacroTotals={selectedMacroTotals}
              macroStatuses={selectedMacroStatuses}
              macroModes={dashboard.macroModes}
              showDeltas={canEdit}
              sharedMacros={sharedMacros}
            />
          )}

          {showCat('nutrition') && (
            <section aria-labelledby="entries-heading" className={CARD}>
              <div className="flex items-baseline justify-between gap-3">
                <h2 id="entries-heading" tabIndex={-1} className="flex items-baseline gap-2 text-base font-semibold outline-none">
                  {t('dashboard.entriesSectionTitle')}
                  {entries.length > 0 && <span className="text-sm font-normal text-muted-foreground tabular-nums">{entries.length}</span>}
                </h2>
                <span className="min-w-0 truncate text-sm text-muted-foreground">
                  {t('dashboard.entriesDateAndLabel', { date: formatDay(selectedDate, 'short'), label: viewName })}
                </span>
              </div>
              {entriesLoaded && entries.length === 0 ? (
                canAdd ? (
                  <EmptyState
                    icon={UtensilsCrossed}
                    title={t('emptyDay.title')}
                    body={t('emptyDay.body')}
                    action={
                      <Button onClick={() => setAddOpen(true)}>
                        <Plus aria-hidden="true" />
                        {t('emptyDay.action')}
                      </Button>
                    }
                  />
                ) : (
                  <p className="py-6 text-center text-sm text-muted-foreground">{t('emptyDay.friend', { name: viewName })}</p>
                )
              ) : (
                <EntryList
                  entries={entries}
                  date={selectedDate}
                  canEdit={canEdit}
                  enabledMacros={dashboard.enabledMacros}
                  caloriesEnabled={dashboard.caloriesEnabled}
                  autoCalcCalories={dashboard.autoCalcCalories}
                  headingId="entries-heading"
                />
              )}
            </section>
          )}

          {wide && dayCards}
        </div>

        <div className="flex min-w-0 flex-col gap-4 lg:col-span-5 lg:gap-6">
          {userId && showCat('todos') && (
            <TodoList date={selectedDate} userId={userId} canEdit={canEdit} timezone={dashboard.timeZone || 'UTC'} />
          )}

          {!wide && dayCards}


          <Timeline
            sharedViews={dashboard.sharedViews}
            range={dashboard.range}
            todayStr={dashboard.todayStr}
            selectedDate={selectedDate}
            viewedUserId={userId}
            onPick={setView}
            onSelectUser={setUser}
          />

          {canEdit && <PlanCard weightUnit={dashboard.weightUnit} />}
        </div>
      </div>

      {/* One add-food flow at every width: below lg the FAB, at lg the header
          button. Both open the same dialog, and only for your own day. */}
      {canAdd && (
        <>
          <Button
            size="icon"
            aria-label={t('entries.addFood')}
            data-fab=""
            onClick={() => setAddOpen(true)}
            className="fixed right-4 bottom-[calc(4.5rem+env(safe-area-inset-bottom))] z-40 size-14 rounded-2xl shadow-lg active:scale-95 lg:hidden"
          >
            <Plus className="size-6" aria-hidden="true" />
          </Button>
          <AddFoodDrawer
            open={addOpen}
            onOpenChange={setAddOpen}
            selectedDate={selectedDate}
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
