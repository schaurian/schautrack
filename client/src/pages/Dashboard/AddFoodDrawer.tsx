import { useTranslation } from 'react-i18next';
import { Sheet } from '@/components/legacy/Sheet';
import type { DashboardData } from '@/types';
import EntryForm from './EntryForm';
import SavedFoodsRow from './SavedFoodsRow';

export interface AddFoodDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedDate: string;
  config: Pick<
    DashboardData,
    'caloriesEnabled' | 'autoCalcCalories' | 'enabledMacros' | 'hasAiEnabled' | 'aiUsage' | 'aiProviderName' | 'barcodeEnabled'
  >;
  /** Dashboard closes the dialog and invalidates ['dashboard'] and ['day-entries']. */
  onTracked: () => void;
}

// The Add food flow, extracted verbatim from Dashboard (Foundation). L2 moves it
// onto ResponsiveDialog with in-dialog scanner/photo/saved views.
export default function AddFoodDrawer({ open, onOpenChange, selectedDate, config, onTracked }: AddFoodDrawerProps) {
  const { t } = useTranslation('dashboard');
  return (
    <Sheet open={open} onClose={() => onOpenChange(false)} title={t('entries.addFood')}>
      <SavedFoodsRow selectedDate={selectedDate} onTracked={() => onOpenChange(false)} />
      <EntryForm
        selectedDate={selectedDate}
        caloriesEnabled={config.caloriesEnabled}
        autoCalcCalories={config.autoCalcCalories}
        enabledMacros={config.enabledMacros}
        hasAiEnabled={config.hasAiEnabled}
        aiUsage={config.aiUsage}
        aiProviderName={config.aiProviderName}
        barcodeEnabled={config.barcodeEnabled}
        onSubmit={onTracked}
      />
    </Sheet>
  );
}
