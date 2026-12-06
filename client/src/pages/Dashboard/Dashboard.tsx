import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useRequireAuth } from '@/hooks/useAuth';
import { getDashboard, getDayEntries } from '@/api/entries';
import { getWeightDay } from '@/api/weight';
import { useDashboardStore } from '@/stores/dashboardStore';
import { computeMacroStatus } from '@/lib/macros';
import { formatDay } from '@/lib/format';
import { followToday } from '@/lib/date';
import { useDayRollover } from '@/hooks/useDayRollover';
import { viewLabel } from './viewLabel';
import { QueryError } from '@/components/legacy/QueryError';
import { SectionLabel } from '@/components/legacy/SectionLabel';
import { Sheet } from '@/components/legacy/Sheet';
import { Fab } from '@/components/legacy/Fab';
import TodayPanel from './TodayPanel';
import GoalPromptCard from './GoalPromptCard';
import { shouldShowGoalPrompt } from '@/lib/goalFeedback';
import EntryForm from './EntryForm';
import SavedFoodsRow from './SavedFoodsRow';
import Timeline from './Timeline';
import EntryList from './EntryList';
import WeightRow from './WeightRow';
import PlanCard from './PlanCard';
import TodoList from './TodoList';
import NoteEditor from './NoteEditor';

// The server's todayStr as of the last dashboard render; see followToday below.
let lastSeenToday: string | undefined;

export default function Dashboard() {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const { user, isLoading: authLoading } = useRequireAuth();
  const dateInputRef = useRef<HTMLInputElement>(null);
  const { selectedDate, currentUserId, currentLabel, canEdit, rangePreset, rangeStart, rangeEnd, selectUser, selectDay } = useDashboardStore();
  const [addOpen, setAddOpen] = useState(false);

  // Fetch dashboard data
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

  // Set self as current user on first load
  useEffect(() => {
    if (dashboard && !currentUserId) {
      selectUser(dashboard.user.id, t('store.you'), true);
      selectDay(dashboard.selectedDate);
    }
  }, [dashboard, currentUserId, selectUser, selectDay, t]);

  // A tab left open across midnight refetches (on focus, SSE) and the server's
  // todayStr moves on — but selectedDate would stay on yesterday, dropping the
  // "Today" label and filing new entries under the previous day. Follow the
  // day only when the user was on today. lastSeenToday is module-level so it
  // also covers leaving the dashboard open in the store and coming back to it.
  const todayStr = dashboard?.todayStr;
  // And don't wait for a refetch to notice: re-check just after the user's
  // own midnight (stored zone, as the server counts days), so a tab left
  // visible across 00:00 moves on by itself.
  useDayRollover(dashboard?.timeZone, () => {
    void refetch();
  });
  useEffect(() => {
    if (!todayStr) return;
    const next = followToday(selectedDate, lastSeenToday, todayStr);
    lastSeenToday = todayStr;
    if (next !== selectedDate) selectDay(next);
  }, [todayStr, selectedDate, selectDay]);

  const effectiveUserId = currentUserId || dashboard?.user.id;
  const activeView = dashboard?.sharedViews.find((v) => v.userId === effectiveUserId);
  // Self-view always shows everything (canEdit); a friend view shows only shared categories.
  const showCat = (cat: 'nutrition' | 'weight' | 'todos' | 'notes') =>
    canEdit || !!activeView?.shares?.[cat];

  // Fetch entries for selected day
  const { data: dayData } = useQuery({
    queryKey: ['day-entries', effectiveUserId, selectedDate],
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- `enabled` below gates this queryFn on effectiveUserId being set
    queryFn: () => getDayEntries(effectiveUserId!, selectedDate),
    enabled: !!effectiveUserId && !!selectedDate,
    placeholderData: keepPreviousData,
  });

  // Fetch weight for selected day
  const { data: weightData } = useQuery({
    queryKey: ['weight', effectiveUserId, selectedDate],
    queryFn: () => getWeightDay(selectedDate, effectiveUserId),
    enabled: !!effectiveUserId && !!selectedDate,
    placeholderData: keepPreviousData,
  });

  // Compute selected day's totals from entries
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

  const selectedCalorieStatus = useMemo(() => {
    if (!dashboard) return { statusClass: '', statusText: '' };
    return computeMacroStatus(selectedTotal, dashboard.dailyGoal, dashboard.macroModes?.calories || 'limit', dashboard.user.goalThreshold);
  }, [selectedTotal, dashboard]);

  const selectedMacroStatuses = useMemo(() => {
    if (!dashboard) return {};
    const statuses: Record<string, { statusClass: string; statusText: string }> = {};
    for (const key of dashboard.enabledMacros) {
      const total = selectedMacroTotals[key] || 0;
      const goal = dashboard.macroGoals[key] ?? null;
      statuses[key] = computeMacroStatus(total, goal, dashboard.macroModes?.[key] || 'limit', dashboard.user.goalThreshold);
    }
    return statuses;
  }, [selectedMacroTotals, dashboard]);

  if (isError && !dashboard) {
    return <QueryError error={error} onRetry={() => refetch()} retrying={isFetching} />;
  }

  if (authLoading || isLoading || !dashboard) {
    return <div className="flex items-center justify-center py-12"><div className="size-6 rounded-full border-2 border-primary border-t-transparent animate-spin" /></div>;
  }

  // Mobile browsers open the native calendar when a date input is tapped, but
  // desktop Chrome/Firefox only open it from the input's indicator button —
  // which is invisible on this ghost pill. Without showPicker(), clicking the
  // pill on a desktop just focuses an input nobody can see. focus() is the
  // fallback for browsers without showPicker, and for the NotAllowedError it
  // throws outside a user gesture.
  const dateLabel = selectedDate === dashboard.todayStr
    ? t('dashboard.todayLabel')
    : formatDay(selectedDate, 'short');

  const openDatePicker = () => {
    const el = dateInputRef.current;
    if (!el) return;
    try {
      el.showPicker();
    } catch {
      el.focus();
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <h1 className="sr-only">{t('nav.dashboard', { ns: 'common' })}</h1>
      {/* No visible page title: the nav already names this page, and the pill below
          carries the only thing the heading added — which day you are looking
          at. It reads "Today" for today and the date otherwise. */}
      <header className="flex items-center justify-end px-1 pt-1">
        {/* Ghost date pill. Pointer and keyboard take different routes to the
            same native picker. A tap or click lands on the transparent date
            input laid over the pill, which is what mobile browsers need to open
            their calendar (and onClick calls showPicker() for desktop — see
            openDatePicker). The keyboard gets the pill itself, a real button
            with a visible focus ring and a name that says what it does; the
            input is out of the tab order and hidden from assistive tech, where
            it used to take focus with no outline and no visible change. The
            input sits on top, so hover is styled from the wrapper (group). */}
        <div className="group relative inline-flex">
          <button
            type="button"
            onClick={openDatePicker}
            aria-label={t('dashboard.changeDateAriaLabel', { date: dateLabel })}
            className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.04] px-3 py-1.5 text-[13px] text-muted-foreground transition-colors group-hover:border-white/20 group-hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          >
            <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="4" width="18" height="18" rx="2" /><path d="M16 2v4" /><path d="M8 2v4" /><path d="M3 10h18" />
            </svg>
            <span className="tabular-nums">{dateLabel}</span>
          </button>
          <input
            ref={dateInputRef}
            type="date"
            tabIndex={-1}
            aria-hidden="true"
            className="absolute inset-0 cursor-pointer opacity-0"
            value={selectedDate}
            onClick={openDatePicker}
            onChange={(e) => e.target.value && selectDay(e.target.value)}
          />
        </div>
      </header>

      {shouldShowGoalPrompt({ canEdit, caloriesEnabled: dashboard.caloriesEnabled, dailyGoal: dashboard.dailyGoal }) && (
        <GoalPromptCard userId={dashboard.user.id} />
      )}

      {showCat('nutrition') && (
        <TodayPanel
          dailyGoal={dashboard.dailyGoal}
          todayTotal={selectedTotal}
          caloriesEnabled={dashboard.caloriesEnabled}
          calorieStatus={selectedCalorieStatus}
          enabledMacros={dashboard.enabledMacros}
          macroGoals={dashboard.macroGoals}
          todayMacroTotals={selectedMacroTotals}
          macroStatuses={selectedMacroStatuses}
          macroModes={dashboard.macroModes}
          selectedDate={selectedDate}
          todayStr={dashboard.todayStr}
          showDeltas={canEdit}
        />
      )}

      {/* One add-food flow at every width: the FAB opens the sheet, which is a
          bottom sheet on mobile and a centered dialog on desktop. Desktop used
          to get an always-open inline form instead; two flows meant two sets of
          behaviour to keep in step for no gain. */}
      {canEdit && (
        <>
          <Fab aria-label={t('entries.addFood')} onClick={() => setAddOpen(true)} />
          <Sheet open={addOpen} onClose={() => setAddOpen(false)} title={t('entries.addFood')}>
            <SavedFoodsRow selectedDate={selectedDate} onTracked={() => setAddOpen(false)} />
            <EntryForm
              selectedDate={selectedDate}
              caloriesEnabled={dashboard.caloriesEnabled}
              autoCalcCalories={dashboard.autoCalcCalories}
              enabledMacros={dashboard.enabledMacros}
              hasAiEnabled={dashboard.hasAiEnabled}
              aiUsage={dashboard.aiUsage}
              aiProviderName={dashboard.aiProviderName}
              barcodeEnabled={dashboard.barcodeEnabled}
              onSubmit={() => {
                setAddOpen(false);
                // Refresh locally as well as via the entry-change SSE echo. The
                // echo alone is not enough: it only reaches this tab if the write
                // and the open stream were served by the same instance, so behind
                // a load balancer the entry would often not appear until reload.
                // TanStack dedupes the echo's invalidation into this refetch when
                // both land together, so the cost is not a guaranteed double-fetch.
                queryClient.invalidateQueries({ queryKey: ['dashboard'] });
                queryClient.invalidateQueries({ queryKey: ['day-entries'] });
              }}
            />
          </Sheet>
        </>
      )}

      <Timeline
        sharedViews={dashboard.sharedViews}
        range={dashboard.range}
        todayStr={dashboard.todayStr}
      />

      {effectiveUserId && selectedDate && showCat('todos') && (
        <TodoList
          date={selectedDate}
          userId={effectiveUserId}
          canEdit={canEdit}
          timezone={dashboard?.timeZone || 'UTC'}
        />
      )}

      {effectiveUserId && selectedDate && showCat('notes') && (
        <NoteEditor
          date={selectedDate}
          userId={effectiveUserId}
          canEdit={canEdit}
        />
      )}

      {showCat('nutrition') && (
        <section className="surface p-4">
          <SectionLabel headingId="entries-heading" right={<span className="min-w-0 truncate text-xs text-muted-foreground">{t('dashboard.entriesDateAndLabel', { date: formatDay(selectedDate, 'short'), label: activeView ? viewLabel(activeView, t) : currentLabel })}</span>}>
            {t('dashboard.entriesSectionTitle')}
          </SectionLabel>
          <EntryList
            entries={dayData?.entries || []}
            date={selectedDate}
            canEdit={canEdit}
            enabledMacros={dashboard.enabledMacros}
            caloriesEnabled={dashboard.caloriesEnabled}
            autoCalcCalories={dashboard.autoCalcCalories}
            headingId="entries-heading"
          />
        </section>
      )}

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

      {canEdit && <PlanCard weightUnit={dashboard.weightUnit} />}
    </div>
  );
}
