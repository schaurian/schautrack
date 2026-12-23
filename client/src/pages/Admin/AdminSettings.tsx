import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Lock, RotateCw, TriangleAlert } from 'lucide-react';
import { saveAdminSettings } from '@/api/admin';
import { useToastStore } from '@/stores/toastStore';
import { useAutosave } from '@/hooks/useAutosave';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

/** Sentinel for "no value"; Radix Select disallows an item with value="". */
const UNSET = '__unset__';

export interface SettingMeta {
  value: string;
  source: string;
  section: string;
  tier: 'hot' | 'restart';
  secret: boolean;
  dangerous: boolean;
  help: string;
  isSet: boolean;
  envVar: string;
}

// Order in which sections are rendered; titles/descriptions come from the
// `admin.sections.<key>` i18n catalog.
const SECTION_ORDER = ['general', 'ai', 'oidc', 'passkeys', 'features', 'smtp', 'security', 'seo'];

export default function AdminSettings({
  settings,
  settingsOrder,
  onSave,
}: {
  settings: Record<string, SettingMeta>;
  settingsOrder: string[];
  onSave: () => void;
}) {
  const { t } = useTranslation('settings');
  // values are user-edited drafts; only keys present here are sent on save.
  // Secret fields default to absent (we never receive the stored value); a
  // user typing into one populates the draft.
  const [values, setValues] = useState<Record<string, string>>({});

  // Group settings by section, preserving the canonical order from the server.
  const sections: Record<string, string[]> = {};
  for (const key of settingsOrder) {
    const s = settings[key];
    if (!s) continue;
    (sections[s.section] ??= []).push(key);
  }

  // Autosave like the rest of the app. Dangerous settings still require the
  // typed confirmation before they leave the browser — a declined prompt
  // reverts that field's draft while the rest of the change still saves.
  const saveFn = useCallback(async (draft: Record<string, string>) => {
    // Only send settings that aren't env-controlled.
    const editable = Object.fromEntries(
      Object.entries(draft).filter(([k]) => settings[k]?.source !== 'env'),
    );

    for (const k of Object.keys(editable)) {
      if (!settings[k]?.dangerous) continue;
      const meta = settings[k];
      const phrase = k === 'passkeys_rp_id' ? t('admin.confirmPhraseInvalidatePasskeys')
        : t('admin.confirmPhraseGeneric');
      const typed = window.prompt(
        t('admin.dangerousPrompt', { envVar: meta.envVar, help: meta.help, phrase }),
      );
      if (typed !== phrase) {
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- removing a declined key from a fresh local copy; keys come from our own settings map, not user input
        delete editable[k];
        setValues((prev) => {
          const next = { ...prev };
          // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- same: copy-minus-key state update on our own keys
          delete next[k];
          return next;
        });
        useToastStore.getState().addToast('info', t('admin.saveCancelled'));
      }
    }
    if (Object.keys(editable).length === 0) return;

    await saveAdminSettings(editable);
    setValues((prev) => {
      const next = { ...prev };
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clearing saved drafts out of a fresh copy; keys are our own setting names
      for (const k of Object.keys(editable)) delete next[k];
      return next;
    });
    onSave();
  }, [settings, onSave, t]);

  useAutosave(values, saveFn);

  return (
    <section className="flex flex-col gap-4 lg:gap-6" aria-labelledby="admin-settings-heading">
      <h2 id="admin-settings-heading" className="text-base font-semibold">{t('admin.appSettingsHeading')}</h2>
      {SECTION_ORDER.map((sectionKey) => {
        const keys = sections[sectionKey];
        if (!keys || keys.length === 0) return null;
        const title = t(`admin.sections.${sectionKey}.title`);
        const description = t(`admin.sections.${sectionKey}.description`, { defaultValue: '' }) || undefined;
        return (
          <SettingsSection
            key={sectionKey}
            title={title}
            description={description}
            keys={keys}
            settings={settings}
            values={values}
            setValues={setValues}
          />
        );
      })}
    </section>
  );
}

function SettingsSection({
  title,
  description,
  keys,
  settings,
  values,
  setValues,
}: {
  title: string;
  description?: string;
  keys: string[];
  settings: Record<string, SettingMeta>;
  values: Record<string, string>;
  setValues: (next: Record<string, string>) => void;
}) {
  return (
    <Card className="gap-4 py-4 lg:py-6">
      <CardHeader className="px-4 lg:px-6">
        <h3 className="text-base font-semibold">{title}</h3>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="flex flex-col gap-5 px-4 lg:px-6">
        {keys.map((key) => (
          <SettingField
            key={key}
            settingKey={key}
            meta={settings[key]}
            draft={values[key]}
            isDirty={key in values}
            onChange={(v) => setValues({ ...values, [key]: v })}
          />
        ))}
      </CardContent>
    </Card>
  );
}

function SettingField({
  settingKey,
  meta,
  draft,
  isDirty,
  onChange,
}: {
  settingKey: string;
  meta: SettingMeta;
  draft: string | undefined;
  isDirty: boolean;
  onChange: (v: string) => void;
}) {
  const { t } = useTranslation('settings');
  const [revealing, setRevealing] = useState(false);
  const isEnv = meta.source === 'env';
  const isBool = ['enable_barcode', 'oidc_require_invite', 'smtp_secure', 'trust_proxy', 'robots_index'].includes(settingKey);
  const isRegistrationMode = settingKey === 'enable_registration';
  // isDirty === `key in values`, so a dirty row always has a draft string;
  // `??` encodes that invariant without a non-null assertion.
  const value = draft ?? meta.value;

  // Secrets: don't pre-populate the input. Show a "set" indicator + Replace
  // button. Once revealing, show an empty input the user types into.
  const showSecretMask = meta.secret && !isDirty && !revealing;

  const fieldId = `admin-setting-${settingKey}`;
  return (
    <div className="flex flex-col gap-2" data-testid={`admin-field-${settingKey}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Label htmlFor={fieldId} className="font-mono text-xs">{meta.envVar}</Label>
        {isEnv && (
          <Badge variant="outline">
            <Lock aria-hidden="true" />
            {t('adminBadges.env')}
          </Badge>
        )}
        {meta.tier === 'restart' && !isEnv && (
          <Badge variant="secondary" title={t('admin.restartRequiredTitle')}>
            <RotateCw aria-hidden="true" />
            {t('adminBadges.restart')}
          </Badge>
        )}
        {meta.dangerous && !isEnv && (
          <Badge variant="destructive">
            <TriangleAlert aria-hidden="true" />
            {t('adminBadges.dangerous')}
          </Badge>
        )}
        {isDirty && <span className="text-xs text-muted-foreground">{t('admin.unsavedBadge')}</span>}
      </div>

      {isRegistrationMode ? (
        <Select value={value || UNSET} onValueChange={(v) => onChange(v === UNSET ? '' : v)} disabled={isEnv}>
          <SelectTrigger id={fieldId} data-testid={fieldId} className="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value={UNSET}>{t('admin.registrationDefault')}</SelectItem>
            <SelectItem value="open">{t('admin.registrationOpen')}</SelectItem>
            <SelectItem value="invite">{t('admin.registrationInvite')}</SelectItem>
            <SelectItem value="false">{t('admin.registrationDisabled')}</SelectItem>
          </SelectContent>
        </Select>
      ) : isBool ? (
        <Select value={value || UNSET} onValueChange={(v) => onChange(v === UNSET ? '' : v)} disabled={isEnv}>
          <SelectTrigger id={fieldId} data-testid={fieldId} className="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value={UNSET}>{t('admin.unset')}</SelectItem>
            <SelectItem value="true">{t('admin.boolTrue')}</SelectItem>
            <SelectItem value="false">{t('admin.boolFalse')}</SelectItem>
          </SelectContent>
        </Select>
      ) : showSecretMask ? (
        <div className="flex items-center gap-2">
          <span
            className={cn(
              'flex h-11 flex-1 items-center rounded-md border border-input bg-muted px-3 text-sm lg:h-9',
              // An env-locked value is dimmed with the muted text token, not
              // opacity: this is status text, not a disabled control, so it
              // must keep 4.5:1 (opacity-50 halved it).
              meta.isSet && !isEnv ? 'text-foreground' : 'text-muted-foreground',
            )}
          >
            {meta.isSet ? t('admin.secretStored') : t('admin.unset')}
          </span>
          <Button type="button" variant="outline" onClick={() => setRevealing(true)} disabled={isEnv}>
            {t('admin.replace')}
          </Button>
        </div>
      ) : (
        <Input
          id={fieldId}
          type={meta.secret ? 'password' : 'text'}
          value={value || ''}
          onChange={(e) => onChange(e.target.value)}
          disabled={isEnv}
          placeholder={meta.secret ? t('admin.secretPlaceholder') : ''}
          autoComplete={meta.secret ? 'new-password' : 'off'}
        />
      )}

      {meta.help && <p className="text-sm text-muted-foreground">{meta.help}</p>}
    </div>
  );
}

