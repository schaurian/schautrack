import { Suspense, useEffect, useRef, useState, type ComponentType } from 'react';
import { useTranslation } from 'react-i18next';
import { Bookmark, Camera, ChevronLeft, MessageSquareText, ScanBarcode } from 'lucide-react';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { useOverlayHistory, whenHistorySettled } from '@/hooks/useOverlayHistory';
import { lazyRoute } from '@/lib/lazyRoute';
import { cn } from '@/lib/utils';
import { setAIPhotoConsent } from '@/api/ai';
import type { AIUsage, DashboardData } from '@/types';
import EntryForm, { type EntryFormHandle, type ScanResult } from './EntryForm';
import SavedFoodsRow from './SavedFoodsRow';
import RecentFoodsRow from './RecentFoodsRow';
import { SavedFoodsManager, isLocalEscape } from './SavedFoodsModal';

// Lazy so their chunks (the barcode panel pulls in the heavy quagga2 decoder)
// are only fetched when a user first opens that view, not on every page load.
const BarcodePanel = lazyRoute(() => import('./BarcodeScanModal').then((m) => ({ default: m.BarcodePanel })));
const AIPhotoPanel = lazyRoute(() => import('./AIPhotoModal').then((m) => ({ default: m.AIPhotoPanel })));
const AIDescribePanel = lazyRoute(() => import('./AIDescribePanel').then((m) => ({ default: m.AIDescribePanel })));

export interface AddFoodDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedDate: string;
  /** The account's today: the form's Date field offers nothing later. */
  maxDate?: string;
  config: Pick<
    DashboardData,
    'caloriesEnabled' | 'autoCalcCalories' | 'enabledMacros' | 'hasAiEnabled' | 'aiUsage' | 'aiProviderName' | 'aiPhotoConsent' | 'barcodeEnabled'
  >;
  /** Dashboard closes the dialog and invalidates ['dashboard'] and ['day-entries']. */
  onTracked: () => void;
}

export type AddFoodView = 'log' | 'scan' | 'photo' | 'describe' | 'manage';

const LAYER: Record<Exclude<AddFoodView, 'log'>, string> = {
  scan: 'scanner',
  photo: 'scanner',
  describe: 'scanner',
  manage: 'saved-foods',
};

/**
 * Add food: one dialog. The form view ("log") has the ways to add, the
 * quick-add chips, the form and a sticky Track row. Scan, Photo, Describe and
 * Saved foods replace that body (the form stays mounted, hidden, so typed values
 * survive) and come back to it with the header's Back, Escape or phone Back.
 */
export default function AddFoodDrawer({ open, onOpenChange, selectedDate, maxDate, config, onTracked }: AddFoodDrawerProps) {
  const { t } = useTranslation('dashboard');
  const [view, setView] = useState<AddFoodView>('log');
  // The form's Date field, which the user can move off the dashboard's day: a
  // saved-food chip logs to the same day the form would.
  const [formDate, setFormDate] = useState(selectedDate);
  const [aiUsage, setAiUsage] = useState<AIUsage | null>(config.aiUsage);
  const formRef = useRef<EntryFormHandle>(null);
  const backRef = useRef<HTMLButtonElement>(null);
  const lastMethodRef = useRef<HTMLElement | null>(null);

  // A camera panel, once opened, stays mounted while the dialog is (so its
  // chunk loads once and its own !isOpen clean-up runs); hidden, its camera is off.
  const scanMounted = useRef(false);
  const photoMounted = useRef(false);
  const describeMounted = useRef(false);
  if (view === 'scan') scanMounted.current = true;
  if (view === 'photo') photoMounted.current = true;
  if (view === 'describe') describeMounted.current = true;

  useEffect(() => setAiUsage(config.aiUsage), [config.aiUsage]);
  const [aiConsent, setAiConsent] = useState(config.aiPhotoConsent);
  useEffect(() => setAiConsent(config.aiPhotoConsent), [config.aiPhotoConsent]);

  useEffect(() => {
    if (open) return;
    setView('log');
    lastMethodRef.current = null;
    scanMounted.current = false;
    photoMounted.current = false;
    describeMounted.current = false;
  }, [open]);

  // Phone Back in a sub-view returns to the form: the view is an overlay of
  // its own in the history stack, on top of the dialog's entry.
  useOverlayHistory(open && view !== 'log', () => setView('log'));

  // Focus follows the view: the Back control in a sub-view, and the method
  // button that opened it on the way back.
  useEffect(() => {
    if (!open) return;
    if (view !== 'log') backRef.current?.focus();
    else if (lastMethodRef.current?.isConnected) lastMethodRef.current.focus();
  }, [view, open]);

  const go = (next: Exclude<AddFoodView, 'log'>) => {
    lastMethodRef.current = document.activeElement as HTMLElement | null;
    setView(next);
  };
  const back = () => setView('log');

  // Closing from a sub-view (×, drag, overlay) first leaves the view and waits
  // for its history entry to pop; closing both at once would leave the
  // dialog's own entry behind, and the next phone Back would do nothing.
  const handleOpenChange = async (next: boolean) => {
    if (next) {
      onOpenChange(true);
      return;
    }
    if (view !== 'log') {
      setView('log');
      await whenHistorySettled();
    }
    onOpenChange(false);
  };

  const handleEscape = (e: KeyboardEvent) => {
    if (view === 'log') return;
    // Escape in a sub-view goes back to the form; it never closes Add food.
    e.preventDefault();
    if (isLocalEscape(e)) return; // an in-place edit in the manager cancels itself
    setView('log');
  };

  const applyResult = (result: ScanResult) => {
    formRef.current?.applyResult(result);
    // Focus goes back to the method that opened the view, as with Back.
    setView('log');
  };

  // A photo and a description draw on the same daily allowance. A photo's
  // answer always fills the form; a description's is counted when it arrives,
  // since it may be re-estimated or left without filling anything.
  const countEstimate = () =>
    setAiUsage((u) => (u && u.limit > 0 ? { ...u, used: u.used + 1, remaining: Math.max(0, u.remaining - 1) } : u));
  const applyEstimate = (result: ScanResult) => {
    applyResult(result);
    countEstimate();
  };
  const recordConsent = async () => {
    await setAIPhotoConsent(true);
    setAiConsent(true);
  };

  const aiLimited = !!aiUsage && aiUsage.limit > 0;
  const aiDisabled = aiLimited && aiUsage.remaining === 0;

  return (
    <ResponsiveDialog
      open={open}
      onOpenChange={handleOpenChange}
      // The Saved foods view is titled as in the apps (review r1 #12).
      title={view === 'manage' ? t('addFood.saved') : t('entries.addFood')}
      onEscapeKeyDown={handleEscape}
      headerStart={
        view !== 'log' ? (
          <Button
            ref={backRef}
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={t('ui.back', { ns: 'common' })}
            title={t('addFood.backToForm')}
            onClick={back}
          >
            <ChevronLeft />
          </Button>
        ) : undefined
      }
      bodyProps={view !== 'log' ? { 'data-modal-layer': LAYER[view] } : undefined}
    >
      <div hidden={view !== 'log'} className={cn('flex flex-col gap-5 pt-1', view !== 'log' && 'hidden')}>
        <div role="group" aria-label={t('addFood.methods')} className="flex gap-2">
          {config.barcodeEnabled && (
            <MethodButton icon={ScanBarcode} label={t('addFood.scan')} onClick={() => go('scan')} />
          )}
          {config.hasAiEnabled && (
            <MethodButton
              icon={Camera}
              label={t('addFood.photo')}
              onClick={() => go('photo')}
              disabled={aiDisabled}
              title={aiDisabled ? t('entries.aiLimitReachedTitle') : t('entries.estimateAiTitle')}
            />
          )}
          {config.hasAiEnabled && (
            <MethodButton
              icon={MessageSquareText}
              label={t('addFood.describe')}
              onClick={() => go('describe')}
              disabled={aiDisabled}
              title={aiDisabled ? t('entries.aiLimitReachedTitle') : t('addFood.describeTitle')}
            />
          )}
          <MethodButton icon={Bookmark} label={t('addFood.saved')} onClick={() => go('manage')} />
        </div>
        {config.hasAiEnabled && aiLimited && (
          // Says what the number is (review r1 #22): a bare "10" on the Photo tile read as a notification count.
          <p data-testid="ai-usage-remaining" className="-mt-3 text-xs text-muted-foreground tabular-nums">
            {t('addFood.aiEstimatesLeft', { count: aiUsage.remaining })}
          </p>
        )}

        <SavedFoodsRow selectedDate={formDate} onTracked={() => onOpenChange(false)} onManage={() => go('manage')} />

        <RecentFoodsRow selectedDate={formDate} onTracked={() => onOpenChange(false)} />

        <EntryForm
          ref={formRef}
          selectedDate={selectedDate}
          maxDate={maxDate}
          onDateChange={setFormDate}
          caloriesEnabled={config.caloriesEnabled}
          autoCalcCalories={config.autoCalcCalories}
          enabledMacros={config.enabledMacros}
          onSubmit={onTracked}
        />
      </div>

      {scanMounted.current && (
        <div hidden={view !== 'scan'} className={cn('pt-1', view !== 'scan' && 'hidden')}>
          <Suspense fallback={<PanelSkeleton />}>
            <BarcodePanel
              isOpen={view === 'scan'}
              onResult={applyResult}
              onBack={back}
              enabledMacros={config.enabledMacros}
            />
          </Suspense>
        </div>
      )}

      {photoMounted.current && (
        <div hidden={view !== 'photo'} className={cn('pt-1', view !== 'photo' && 'hidden')}>
          <Suspense fallback={<PanelSkeleton />}>
            <AIPhotoPanel
              isOpen={view === 'photo'}
              onResult={applyEstimate}
              onBack={back}
              enabledMacros={config.enabledMacros}
              providerName={config.aiProviderName}
              consented={aiConsent}
              onConsent={recordConsent}
            />
          </Suspense>
        </div>
      )}

      {describeMounted.current && (
        <div hidden={view !== 'describe'} className={cn('pt-1', view !== 'describe' && 'hidden')}>
          <Suspense fallback={<PanelSkeleton />}>
            <AIDescribePanel
              isOpen={view === 'describe'}
              onResult={applyResult}
              onEstimated={countEstimate}
              onBack={back}
              enabledMacros={config.enabledMacros}
              providerName={config.aiProviderName}
              consented={aiConsent}
              onConsent={recordConsent}
            />
          </Suspense>
        </div>
      )}

      {view === 'manage' && (
        <div className="pt-1">
          <SavedFoodsManager onBack={back} />
        </div>
      )}
    </ResponsiveDialog>
  );
}

function MethodButton({ icon: Icon, label, onClick, disabled, title }: {
  icon: ComponentType<{ className?: string; 'aria-hidden'?: boolean }>;
  label: string;
  onClick: () => void;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <Button
      type="button"
      variant="outline"
      className="h-auto min-h-16 min-w-0 flex-1 flex-col gap-1 px-2 py-2 text-xs whitespace-normal lg:h-auto"
      onClick={onClick}
      disabled={disabled}
      title={title}
    >
      <Icon className="size-5" aria-hidden />
      {/* hyphens-auto: four methods share a 320 px row, and "Beschreiben" or
          "Lebensmittel" must break inside the word rather than overflow. */}
      <span className="leading-tight hyphens-auto">{label}</span>
    </Button>
  );
}

function PanelSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-busy="true">
      <Skeleton className="h-5 w-40" />
      <Skeleton className="h-11 w-full" />
      <Skeleton className="aspect-[4/3] w-full rounded-lg" />
    </div>
  );
}
