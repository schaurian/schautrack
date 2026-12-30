import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toggleNotesEnabled } from '@/api/notes';
import type { User } from '@/types';
import { useToastStore } from '@/stores/toastStore';
import { SwitchRow } from './SettingsSection';

interface Props {
  user: User;
  onSave: () => void;
}

/** Turns the daily note on the dashboard on or off. */
export default function NoteSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const addToast = useToastStore((s) => s.addToast);
  const [enabled, setEnabled] = useState(user.notesEnabled);
  const [toggling, setToggling] = useState(false);
  // The Today page list below writes the same switch: follow the server's value.
  useEffect(() => {
    if (!toggling) setEnabled(user.notesEnabled);
  }, [user.notesEnabled]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleToggle = async (next: boolean) => {
    setToggling(true);
    try {
      await toggleNotesEnabled(next);
      setEnabled(next);
      onSave();
    } catch {
      addToast('error', t('note.toggleFailed'));
    }
    setToggling(false);
  };

  return (
    <SwitchRow
      data-testid="note-settings-card"
      label={t('note.heading')}
      description={t('note.description')}
      checked={enabled}
      onCheckedChange={handleToggle}
      disabled={toggling}
    />
  );
}
