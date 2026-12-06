import { Monitor, Moon, Sun } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { useThemePref, type ThemePref } from '@/lib/theme';

const OPTIONS: Array<{ value: ThemePref; icon: typeof Sun; key: 'theme.light' | 'theme.dark' | 'theme.system' }> = [
  { value: 'light', icon: Sun, key: 'theme.light' },
  { value: 'dark', icon: Moon, key: 'theme.dark' },
  { value: 'system', icon: Monitor, key: 'theme.system' },
];

/** Light / Dark / System, stored per device (lib/theme.ts). Placed in Settings → Preferences. */
export function ThemeToggle({ id }: { id?: string }) {
  const { t } = useTranslation('common');
  const [pref, setPref] = useThemePref();
  return (
    <ToggleGroup
      id={id}
      type="single"
      variant="outline"
      value={pref}
      // Radix emits '' when the pressed item is clicked again; a theme is always set.
      onValueChange={(v) => v && setPref(v as ThemePref)}
      aria-label={t('theme.label')}
      data-value={pref}
    >
      {OPTIONS.map(({ value, icon: Icon, key }) => (
        <ToggleGroupItem key={value} value={value} className="h-11 gap-1.5 px-3 lg:h-9" aria-label={t(key)}>
          <Icon aria-hidden="true" />
          <span>{t(key)}</span>
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}

export default ThemeToggle;
