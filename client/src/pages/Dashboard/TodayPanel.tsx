import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import { Check, TriangleAlert } from 'lucide-react';
import type { MacroStatus } from '@/types';
import { MACRO_LABELS, resolveGoalMode, type MacroKey } from '@/lib/macros';
import { ringProgress } from '@/lib/ring';
import { MACRO_SWATCH, STATUS_BAR, STATUS_TEXT, toStatus, type Status } from '@/lib/status';
import { Ring } from '@/components/ui/Ring';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import { goalDelta, type GoalDelta } from '@/lib/goalFeedback';
import { formatNumber } from '@/lib/format';

interface Props {
  dailyGoal: number | null;
  todayTotal: number;
  caloriesEnabled: boolean;
  calorieStatus: MacroStatus;
  enabledMacros: string[];
  macroGoals: Record<string, number>;
  todayMacroTotals: Record<string, number>;
  macroStatuses: Record<string, MacroStatus>;
  macroModes: Record<string, string>;
  /**
   * Remaining/over numbers. Off on a friend's view: the goals here are the
   * viewer's own while the totals are the friend's, and "+300 over" would
   * state that mismatch as fact.
   */
  showDeltas: boolean;
  /**
   * The macros the viewed person tracks and therefore shares with their
   * nutrition. Omitted for your own day (everything is yours); null while a
   * friend's list is still loading. A macro outside it prints "Not shared",
   * never a "0 / 250 g" bar that would read as "ate none".
   */
  sharedMacros?: string[] | null;
  /** A finished day with no entries: the calorie line says so instead of "2000 left". */
  nothingLogged?: boolean;
}

/** "480 left" / "+24 over" / "30 to go" / "Goal met", localized. */
function useDeltaText() {
  const { t } = useTranslation('dashboard');
  const { t: tc } = useTranslation('common');
  return (d: GoalDelta) => {
    switch (d.kind) {
      // Grouped like the ring's goal ("/ 2.000"): "noch 2.000", not "noch 2000".
      case 'left': return t('today.left', { amount: formatNumber(d.amount) });
      case 'over': return t('today.over', { amount: formatNumber(d.amount) });
      case 'toGo': return t('today.toGo', { amount: formatNumber(d.amount) });
      case 'met': return tc('macros.goalMet');
    }
  };
}

/** Status icon next to a delta: a check when on track, a triangle otherwise. */
function StatusIcon({ status }: { status: Status }) {
  if (status === 'success') return <Check className="size-3.5" aria-hidden="true" />;
  if (status === 'warning' || status === 'danger') return <TriangleAlert className="size-3.5" aria-hidden="true" />;
  return null;
}

/** The macro's name with its identity swatch; the bar below carries the status. */
function MacroLabel({ macroKey, label }: { macroKey: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5 font-medium">
      <span aria-hidden="true" data-testid={`macro-swatch-${macroKey}`} className={cn('size-2.5 shrink-0 rounded-full', MACRO_SWATCH[macroKey] ?? 'bg-muted-foreground')} />
      {label}
    </span>
  );
}

function MacroRow({ macroKey, label, value, goal, mode, status, showDelta, shared }: {
  macroKey: string;
  label: string;
  value: number;
  goal: number | null;
  mode: string;
  status: MacroStatus;
  showDelta: boolean;
  /** null: not known yet. Unshared macros are listed in one line instead. */
  shared: boolean | null;
}) {
  const deltaText = useDeltaText();

  if (shared === null) {
    return (
      <div className="flex flex-col gap-1.5" aria-hidden="true">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-2 w-full" />
      </div>
    );
  }

  const st = toStatus(status.statusClass);
  const hasGoal = goal != null && goal > 0;
  const pct = hasGoal ? ringProgress(value, goal) : 0;
  const delta = showDelta ? goalDelta(value, goal, mode) : null;
  const text = delta ? deltaText(delta) : '';
  return (
    <div
      role="img"
      data-status={st}
      data-testid={`macro-row-${macroKey}`}
      aria-label={`${label}: ${value}${hasGoal ? ` / ${goal}` : ''} g${text ? `, ${text}` : ''}`}
      title={status.statusText || undefined}
    >
      <div className="flex items-baseline justify-between gap-2 text-sm">
        <MacroLabel macroKey={macroKey} label={label} />
        <span className="tabular-nums">
          <span className="font-semibold">{value}</span>
          <span className="text-muted-foreground">{hasGoal ? ` / ${goal} g` : ' g'}</span>
        </span>
      </div>
      <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted">
        {hasGoal && (
          <div
            data-testid={`macro-bar-${macroKey}`}
            // No verdict yet (today, still open): the macro's own colour, as the ring does.
            className={cn('h-full rounded-full transition-[width] duration-500 ease-out', st === 'none' ? (MACRO_SWATCH[macroKey] ?? STATUS_BAR.none) : STATUS_BAR[st])}
            style={{ width: `${pct}%` }}
          />
        )}
      </div>
      {delta && (
        <p
          data-testid={`macro-delta-${macroKey}`}
          data-status={st}
          className={cn('mt-1 flex items-center justify-end gap-1 text-xs font-medium tabular-nums', STATUS_TEXT[st])}
        >
          <StatusIcon status={st} />
          {text}
        </p>
      )}
    </div>
  );
}

/** The day's summary: calorie ring with what is left, and one bar per macro. */
export default function TodayPanel({
  dailyGoal, todayTotal, caloriesEnabled, calorieStatus,
  enabledMacros, macroGoals, todayMacroTotals, macroStatuses, macroModes, showDeltas, sharedMacros, nothingLogged = false,
}: Props) {
  const { t, i18n } = useTranslation('dashboard');
  const deltaText = useDeltaText();
  const calorieDelta = caloriesEnabled && showDeltas ? goalDelta(todayTotal, dailyGoal, resolveGoalMode('calories', macroModes?.calories)) : null;
  const calorieSt = toStatus(calorieStatus.statusClass);
  // A friend's macros they do not track are not shared. One line names them
  // all; a "Not shared" row per macro filled the card with non-data.
  const unshared = Array.isArray(sharedMacros) ? enabledMacros.filter((key) => !sharedMacros.includes(key)) : [];
  const listFormat = new Intl.ListFormat(i18n.language, { style: 'short', type: 'unit' });

  if (!caloriesEnabled && enabledMacros.length === 0) {
    return (
      <section className="rounded-xl border bg-card p-4 text-sm text-muted-foreground lg:p-6">
        <p>
          {t('dashboard.noNutrientsTracked')}{' '}
          <Link to="/settings#goals" className="font-medium text-foreground underline underline-offset-4">
            {t('dashboard.enableTrackingLink')}
          </Link>
        </p>
      </section>
    );
  }

  return (
    <section
      data-testid="today-summary"
      className={cn('flex items-center gap-5 rounded-xl border bg-card p-4 text-card-foreground lg:gap-6 lg:p-6', enabledMacros.length === 0 && 'justify-center')}
    >
      {caloriesEnabled && (
        <div className="flex shrink-0 flex-col items-center gap-1">
          <Ring
            macroKey="kcal"
            label={t('entries.caloriesLabel')}
            value={todayTotal}
            goal={dailyGoal}
            unit="kcal"
            status={calorieStatus}
            size={112}
          />
          {calorieDelta && (
            <span
              data-testid="calorie-delta"
              data-status={calorieSt}
              className={cn('flex items-center gap-1 text-sm font-medium tabular-nums', STATUS_TEXT[calorieSt])}
            >
              <StatusIcon status={calorieSt} />
              {nothingLogged ? t('timeline.legend.zero') : deltaText(calorieDelta)}
            </span>
          )}
        </div>
      )}
      {enabledMacros.length > 0 && (
        <div className="flex min-w-0 flex-1 flex-col gap-3">
          {enabledMacros.filter((key) => !unshared.includes(key)).map((key) => (
            <MacroRow
              key={key}
              macroKey={key}
              label={MACRO_LABELS[key as MacroKey]?.label || key}
              value={todayMacroTotals[key] || 0}
              goal={macroGoals[key] ?? null}
              mode={resolveGoalMode(key, macroModes?.[key])}
              showDelta={showDeltas}
              status={macroStatuses[key] || { statusClass: '', statusText: '' }}
              shared={sharedMacros === null ? null : true}
            />
          ))}
          {unshared.length > 0 && (
            <p data-testid="macros-not-shared" className="text-sm text-muted-foreground">
              {t('today.notSharedMacros', { macros: listFormat.format(unshared.map((key) => MACRO_LABELS[key as MacroKey]?.label || key)) })}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
