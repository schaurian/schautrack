import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { useTranslation } from 'react-i18next';
import { useAuthStore } from '@/stores/authStore';
import { useOnboardingStore } from '@/stores/onboardingStore';
import { completeOnboarding } from '@/api/onboarding';
import { Button } from '@/components/ui/button';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { cn } from '@/lib/utils';
import { hasCalorieGoal } from '@/lib/goalFeedback';
import { StreakArt, LogArt, DayArt, PlanArt, ShareArt } from './tourArt';

/**
 * First-run explainer. Opens by itself for an account that has never dismissed
 * it, and can be replayed from Settings.
 *
 * The progress indicator is the app's own activity ring rather than a row of
 * dots: the tour teaches "progress toward a goal is a ring that fills" while
 * you read about it. Monochrome, like the rest of the app.
 */

interface Step {
  key: string;
  art: (props: { withAi: boolean }) => React.ReactElement;
}

const STEPS: Step[] = [
  { key: 'welcome', art: StreakArt },
  { key: 'log', art: LogArt },
  { key: 'day', art: DayArt },
  { key: 'plan', art: PlanArt },
  { key: 'share', art: ShareArt },
];

const RING_SIZE = 40;
const RING_R = 16;
const RING_C = 2 * Math.PI * RING_R;

export default function WelcomeTour() {
  const { t } = useTranslation();
  const user = useAuthStore((s) => s.user);
  const open = useOnboardingStore((s) => s.open);
  const start = useOnboardingStore((s) => s.start);
  const close = useOnboardingStore((s) => s.close);
  const navigate = useNavigate();

  const [index, setIndex] = useState(0);
  // Direction of the last move, so the incoming panel slides the way the user
  // is travelling instead of always arriving from the same side.
  const [dir, setDir] = useState<1 | -1>(1);
  // Guards the auto-open: /api/me still says onboardingCompleted=false until
  // the next fetch, so without this the tour would spring back the moment the
  // auth store refreshed after dismissal.
  const autoOpenedRef = useRef(false);

  useEffect(() => {
    if (autoOpenedRef.current || !user || user.onboardingCompleted) return;
    autoOpenedRef.current = true;
    start();
  }, [user, start]);

  // Every opening starts at step one — a replay from Settings is a fresh
  // watch, not a resume of wherever the last one was abandoned.
  useEffect(() => {
    if (!open) return;
    setIndex(0);
    setDir(1);
  }, [open]);

  const dismiss = useCallback(() => {
    close();
    autoOpenedRef.current = true;
    // Fire-and-forget: a failed write only means the tour offers itself again
    // on the next visit, which is better than blocking the dashboard behind a
    // retry dialog.
    completeOnboarding().catch(() => {});
  }, [close]);

  const go = useCallback((delta: 1 | -1) => {
    setDir(delta);
    setIndex((i) => Math.min(STEPS.length - 1, Math.max(0, i + delta)));
  }, []);

  // Arrows step while open (Escape is the dialog's own).
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'ArrowRight') go(1);
      if (e.key === 'ArrowLeft') go(-1);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, go]);

  const step = STEPS[index];
  const isLast = index === STEPS.length - 1;
  const Art = step.art;
  const progress = (index + 1) / STEPS.length;

  // The photo-estimate route only exists when an AI key is configured. Without
  // one the logging step must drop the promise everywhere at once — copy,
  // heading and illustration — or it reads as "three ways" above a list of two.
  const aiAvailable = !!user?.hasAiKey || !!user?.hasGlobalAiKey;
  const suffix = step.key === 'log' && !aiAvailable ? 'NoAi' : '';
  const stepKey = (part: string) => `onboarding.steps.${step.key}.${part}${suffix}`;
  // A new account has no calorie goal, so the dashboard it lands on is a ring
  // with nothing to fill against. End the tour on the one setting that fixes
  // that instead of dropping the user there.
  const needsGoal = !!user && user.macrosEnabled?.calories !== false && !hasCalorieGoal(user);
  const offerGoal = isLast && needsGoal;


  return (
    <ResponsiveDialog
      open={open}
      onOpenChange={(next) => { if (!next) dismiss(); }}
      title={t(stepKey('title'))}
      data-testid="welcome-tour"
      closeButtonProps={{ 'aria-label': t('onboarding.close'), 'data-testid': 'welcome-tour-close' }}
      headerStart={
        // Progress ring — the app's own instrument, filling as you advance.
        <div className="relative shrink-0" style={{ width: RING_SIZE, height: RING_SIZE }} aria-hidden="true">
          <svg width={RING_SIZE} height={RING_SIZE} viewBox={`0 0 ${RING_SIZE} ${RING_SIZE}`} className="-rotate-90">
            <circle cx={RING_SIZE / 2} cy={RING_SIZE / 2} r={RING_R} fill="none" className="stroke-muted" strokeWidth={3} />
            <circle
              cx={RING_SIZE / 2}
              cy={RING_SIZE / 2}
              r={RING_R}
              fill="none"
              className="stroke-foreground"
              strokeWidth={3}
              strokeLinecap="round"
              strokeDasharray={RING_C}
              strokeDashoffset={RING_C * (1 - progress)}
              style={{ transition: 'stroke-dashoffset 0.5s cubic-bezier(0.22, 1, 0.36, 1)' }}
            />
          </svg>
          <span className="absolute inset-0 flex items-center justify-center text-sm font-semibold tabular-nums">
            {index + 1}
          </span>
        </div>
      }
      footer={
        <div className="flex w-full items-center justify-end gap-2">
          {/* With the extra goal button a phone has no room for "5 of 5"; the
              ring in the header already shows the step. */}
          <p className={cn('flex-1 whitespace-nowrap text-xs tabular-nums text-muted-foreground', offerGoal && 'max-sm:hidden')}>
            {t('onboarding.progress', { current: index + 1, total: STEPS.length })}
          </p>
          {index > 0 && (
            <Button variant="ghost" onClick={() => go(-1)}>
              {t('onboarding.back')}
            </Button>
          )}
          <Button
            variant={offerGoal ? 'ghost' : 'default'}
            onClick={() => (isLast ? dismiss() : go(1))}
            data-testid="welcome-tour-next"
            data-autofocus={offerGoal ? undefined : ''}
          >
            {isLast ? t('onboarding.done') : t('onboarding.next')}
          </Button>
          {offerGoal && (
            <Button
              data-autofocus=""
              onClick={async () => {
                dismiss();
                // Closing pops the tour's history entry; navigating before that
                // pop lands would have the pop undo the navigation.
                await whenHistorySettled();
                navigate('/settings#goals');
              }}
              data-testid="welcome-tour-set-goal"
            >
              {t('onboarding.setGoal')}
            </Button>
          )}
        </div>
      }
    >
      <p className="text-sm text-muted-foreground">{t(`onboarding.steps.${step.key}.eyebrow`)}</p>
      {/* The live region has to outlive the steps: the inner div is keyed on
          the index so React remounts it (that is what replays the entry
          animation), and a live region that is itself replaced announces
          nothing. */}
      <div aria-live="polite">
        <div
          key={index}
          className={cn(
            'motion-safe:animate-in motion-safe:fade-in motion-safe:duration-300',
            dir === 1 ? 'motion-safe:slide-in-from-right-4' : 'motion-safe:slide-in-from-left-4',
          )}
        >
          <div
            className="mt-3 aspect-[320/132] w-full overflow-hidden rounded-lg border bg-muted/40 p-3"
            role="img"
            aria-label={t(stepKey('art'))}
          >
            <Art withAi={aiAvailable} />
          </div>
          <p className="mt-4 text-base leading-relaxed text-muted-foreground">{t(stepKey('body'))}</p>
        </div>
      </div>
    </ResponsiveDialog>
  );
}
