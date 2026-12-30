import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toggleTodosEnabled } from '@/api/todos';
import type { User } from '@/types';
import { useToastStore } from '@/stores/toastStore';
import { SwitchRow } from './SettingsSection';

interface Props {
  user: User;
  onSave: () => void;
}

/** Turns the dashboard todo list on or off. */
export default function TodoSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const addToast = useToastStore((s) => s.addToast);
  const [enabled, setEnabled] = useState(user.todosEnabled);
  const [toggling, setToggling] = useState(false);
  // The Today page list below writes the same switch: follow the server's value.
  useEffect(() => {
    if (!toggling) setEnabled(user.todosEnabled);
  }, [user.todosEnabled]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleToggle = async (next: boolean) => {
    setToggling(true);
    try {
      await toggleTodosEnabled(next);
      setEnabled(next);
      onSave();
    } catch {
      addToast('error', t('todo.toggleFailed'));
    }
    setToggling(false);
  };

  return (
    <SwitchRow
      data-testid="todo-settings-card"
      label={t('todo.heading')}
      description={t('todo.description')}
      checked={enabled}
      onCheckedChange={handleToggle}
      disabled={toggling}
    />
  );
}
