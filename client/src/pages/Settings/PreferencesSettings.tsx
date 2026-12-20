import { useState, useCallback, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { User } from '@/types';
import { savePreferences } from '@/api/settings';
import { useAutosave } from '@/hooks/useAutosave';
import i18n, { SUPPORTED_LANGUAGES } from '@/i18n';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ThemeToggle } from '@/components/app/ThemeToggle';
import { activeLocale } from '@/lib/format';
import { WEEK_START_DAY, autoFirstWeekday, type WeekStart } from '@/lib/weekGrid';
import { SettingsCard } from './SettingsSection';

/** Radix Select disallows an item with value="" — map this sentinel back to ''. */
const AUTO = '__auto__';

/** The pickable week starts, in the order the menu lists them. */
const WEEK_STARTS: WeekStart[] = ['monday', 'sunday', 'saturday'];

/** A weekday's full name in the UI's locale, 0 = Sunday ("Monday", "Montag"). */
function weekdayName(day: number, locale: string): string {
  // 2026-11-01 is a Sunday.
  return new Intl.DateTimeFormat(locale, { weekday: 'long' }).format(new Date(2026, 10, 1 + day));
}

interface Props {
  user: User;
  timezones: string[];
  onSave: () => void;
}

function Field({ id, label, children }: { id?: string; label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-2 sm:grid sm:grid-cols-[10rem_1fr] sm:items-center sm:gap-4">
      {/* A ToggleGroup is not labelable; it names itself with aria-label. */}
      {id ? <Label htmlFor={id} className="text-base lg:text-sm">{label}</Label> : <span aria-hidden="true" className="text-base font-medium lg:text-sm">{label}</span>}
      {children}
    </div>
  );
}

export default function PreferencesSettings({ user, timezones, onSave }: Props) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const [timezone, setTimezone] = useState(user.timezone);
  const [weightUnit, setWeightUnit] = useState(user.weightUnit);
  // '' = Automatic (browser language); a code = explicit override.
  const [language, setLanguage] = useState<string>(user.language ?? '');
  // '' = Automatic (from the language/region); a day = explicit choice.
  const [weekStart, setWeekStart] = useState<string>(user.weekStart ?? '');

  const data = useMemo(() => ({ timezone, weightUnit, language, weekStart }), [timezone, weightUnit, language, weekStart]);

  const saveFn = useCallback(async (d: typeof data) => {
    await savePreferences({ weight_unit: d.weightUnit, timezone: d.timezone, language: d.language, week_start: d.weekStart });
    onSave();
  }, [onSave]);

  useAutosave(data, saveFn);

  const onLanguageChange = (code: string) => {
    setLanguage(code);
    if (code === '') {
      localStorage.removeItem('i18nextLng'); // let the browser decide again
      const detected = (navigator.language || 'en').split('-')[0];
      i18n.changeLanguage(detected);
    } else {
      i18n.changeLanguage(code);
    }
  };

  const locale = activeLocale();

  return (
    <>
      <SettingsCard data-testid="theme-settings-card">
        <Field label={tc('theme.label')}>
          {/* Stored per device, not on the server: the Android app and a desktop
              browser often want different themes. */}
          <ThemeToggle id="pref-theme" />
        </Field>
      </SettingsCard>

      <SettingsCard title={t('sections.languageRegion')}>
        <div className="flex flex-col gap-4">
          <Field id="pref-language" label={t('i18n.language')}>
            <Select value={language || AUTO} onValueChange={(v) => onLanguageChange(v === AUTO ? '' : v)}>
              <SelectTrigger id="pref-language" data-testid="pref-language" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value={AUTO}>{t('i18n.automatic')}</SelectItem>
                {SUPPORTED_LANGUAGES.map((l) => <SelectItem key={l.code} value={l.code}>{l.endonym}</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
          <Separator className="sm:hidden" />
          <Field id="pref-weight-unit" label={t('preferences.weightUnit.label')}>
            <Select value={weightUnit} onValueChange={(v) => setWeightUnit(v as 'kg' | 'lb')}>
              <SelectTrigger id="pref-weight-unit" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="kg">{t('preferences.weightUnit.kg')}</SelectItem>
                <SelectItem value="lb">{t('preferences.weightUnit.lb')}</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Separator className="sm:hidden" />
          <Field id="pref-week-start" label={t('preferences.weekStart.label')}>
            <Select value={weekStart || AUTO} onValueChange={(v) => setWeekStart(v === AUTO ? '' : v)}>
              <SelectTrigger id="pref-week-start" data-testid="pref-week-start" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                {/* Automatic names the day it resolves to, so the choice is never a guess. */}
                <SelectItem value={AUTO}>
                  {t('preferences.weekStart.automatic', { day: weekdayName(autoFirstWeekday(language || null, navigator.language), locale) })}
                </SelectItem>
                {WEEK_STARTS.map((ws) => <SelectItem key={ws} value={ws}>{weekdayName(WEEK_START_DAY[ws], locale)}</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
          <Separator className="sm:hidden" />
          <Field id="pref-timezone" label={t('preferences.timezone.label')}>
            <Select value={timezone} onValueChange={setTimezone}>
              <SelectTrigger id="pref-timezone" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                {timezones.map((tz) => <SelectItem key={tz} value={tz}>{tz}</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
        </div>
      </SettingsCard>
    </>
  );
}
