import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toggleBodyFatEnabled } from '@/api/weight';
import type { User } from '@/types';
import { useToastStore } from '@/stores/toastStore';
import { SwitchRow } from './SettingsSection';

interface Props {
  user: User;
  onSave: () => void;
}

/** Adds a body-fat field to each weigh-in. */
export default function BodyFatSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const addToast = useToastStore((s) => s.addToast);
  const [enabled, setEnabled] = useState(user.bodyFatEnabled);
  const [toggling, setToggling] = useState(false);

  const handleToggle = async (next: boolean) => {
    setToggling(true);
    try {
      await toggleBodyFatEnabled(next);
      setEnabled(next);
      onSave();
    } catch {
      addToast('error', t('bodyFat.toggleFailed'));
    }
    setToggling(false);
  };

  return (
    <SwitchRow
      data-testid="body-fat-settings-card"
      label={t('bodyFat.heading')}
      description={t('bodyFat.description')}
      checked={enabled}
      onCheckedChange={handleToggle}
      disabled={toggling}
    />
  );
}
