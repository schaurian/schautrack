import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { listSavedFoods } from '@/api/savedFoods';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import SavedFoodsModal from '@/pages/Dashboard/SavedFoodsModal';
import { SettingsCard } from './SettingsSection';

export default function SavedFoodsSettings() {
  const { t } = useTranslation('settings');
  const [open, setOpen] = useState(false);
  const { data, isLoading } = useQuery({
    queryKey: ['savedFoods'],
    queryFn: listSavedFoods,
  });
  const count = data?.savedFoods.length ?? 0;

  return (
    <SettingsCard
      title={t('savedFoods.heading')}
      description={isLoading ? <Skeleton className="mt-1 h-4 w-48" /> : t('savedFoods.description', { count })}
    >
      <Button variant="outline" className="w-full sm:w-auto sm:self-start" onClick={() => setOpen(true)}>
        {t('savedFoods.manage')}
      </Button>
      <SavedFoodsModal isOpen={open} onClose={() => setOpen(false)} />
    </SettingsCard>
  );
}
