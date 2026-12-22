import { useState, useCallback, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { User } from '@/types';
import { saveAiSettings } from '@/api/settings';
import { setAIPhotoConsent } from '@/api/ai';
import { useToastStore } from '@/stores/toastStore';
import { useAutosave } from '@/hooks/useAutosave';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { LoadingButton } from '@/components/app/LoadingButton';
import { SettingsCard } from './SettingsSection';

/** Radix Select disallows an item with value="" — map this sentinel back to ''. */
const NONE = '__none__';

interface Props {
  user: User;
  onSave: () => void;
}

export default function AISettings({ user, onSave }: Props) {
  // The server refuses a personal key it cannot encrypt; say so up front instead of failing on save.
  const keyStorageOff = user.aiKeyStorageAvailable === false;
  const { t } = useTranslation('settings');
  const [provider, setProvider] = useState(user.preferredAiProvider || '');
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState(user.aiModel || '');
  const [loading, setLoading] = useState(false);
  const addToast = useToastStore((s) => s.addToast);

  // Auto-save provider/model only. The API key is deliberately excluded:
  // debounced saves while typing would store partial keys on the server.
  const autoData = useMemo(() => ({ provider, model }), [provider, model]);

  const autoSaveFn = useCallback(async (d: typeof autoData) => {
    await saveAiSettings({ ai_provider: d.provider, ai_model: d.model });
    onSave();
  }, [onSave]);

  const autosave = useAutosave(autoData, autoSaveFn, { delay: 1200 });

  // The key is submitted explicitly on blur of its input, and the field is
  // only cleared after that save succeeds.
  const [keySaving, setKeySaving] = useState(false);
  const handleKeyBlur = async () => {
    const key = apiKey.trim();
    if (!key) return;
    setKeySaving(true);
    try {
      // The server overwrites provider/model on every save, so send the
      // current values alongside the key.
      await saveAiSettings({ ai_provider: provider, ai_key: key, ai_model: model });
      setApiKey('');
      onSave();
      addToast('success', t('ai.keySaved'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('ai.keySaveFailed'));
    }
    setKeySaving(false);
  };

  const handleClear = async () => {
    setLoading(true);
    try {
      await saveAiSettings({ clear_settings: 'true' });
      setProvider(''); setModel(''); setApiKey('');
      onSave();
      addToast('success', t('ai.settingsCleared'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('ai.clearFailed'));
    }
    setLoading(false);
  };

  const [withdrawing, setWithdrawing] = useState(false);
  const handleWithdraw = async () => {
    setWithdrawing(true);
    try {
      await setAIPhotoConsent(false);
      onSave();
      addToast('success', t('ai.consentWithdrawn'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('ai.clearFailed'));
    }
    setWithdrawing(false);
  };

  const hasSettings = user.hasAiKey || !!provider || !!model;

  return (
    <SettingsCard title={t('ai.heading')} data-testid="ai-settings-card">
      <div className="flex flex-col gap-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor="ai-provider">{t('ai.provider')}</Label>
          <Select value={provider || NONE} onValueChange={(v) => setProvider(v === NONE ? '' : v)}>
            <SelectTrigger id="ai-provider" data-testid="ai-provider" className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE}>{t('ai.providerDefault')}</SelectItem>
              <SelectItem value="openai">OpenAI</SelectItem>
              <SelectItem value="claude">Claude</SelectItem>
              <SelectItem value="gemini">Google Gemini</SelectItem>
              <SelectItem value="ollama">Ollama</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor="ai-model">{t('ai.modelLabel')}</Label>
          <Input id="ai-model" value={model} onChange={(e) => setModel(e.target.value)} placeholder={t('ai.modelPlaceholder')} />
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor="ai-key">{t('ai.apiKeyLabel')}</Label>
          <Input
            id="ai-key"
            type="password"
            autoComplete="off"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            onBlur={handleKeyBlur}
            disabled={keySaving || keyStorageOff}
            placeholder={user.hasAiKey ? t('ai.apiKeyMaskedPlaceholder', { last4: user.aiKeyLast4 }) : t('ai.apiKeyPlaceholder')}
            aria-describedby={keyStorageOff ? 'ai-key-storage-off' : !user.hasAiKey && user.hasGlobalAiKey ? 'ai-key-global' : undefined}
          />
          {keyStorageOff && (
            <p id="ai-key-storage-off" data-testid="ai-key-storage-off" className="text-sm text-muted-foreground">{t('ai.keyStorageUnavailable')}</p>
          )}
          {user.hasAiKey && (
            <p data-testid="ai-key-saved" className="text-sm text-muted-foreground">{t('ai.keySavedHint', { last4: user.aiKeyLast4 })}</p>
          )}
          {!user.hasAiKey && user.hasGlobalAiKey && (
            <p id="ai-key-global" className="text-sm text-muted-foreground">{t('ai.globalKeyNotice')}</p>
          )}
        </div>
        {/* Provider and model save on their own; say so (review r1 #24: the card had no saved state). */}
        <p data-testid="ai-settings-status" className="min-h-5 text-sm text-muted-foreground">
          {autosave.status === 'saved' ? t('status.saved') : ''}
        </p>
      </div>
      {user.aiPhotoConsentProvider && (
        <div className="flex flex-col gap-3 border-t pt-4 sm:flex-row sm:items-center sm:justify-between" data-testid="ai-consent-row">
          <p className="text-sm text-muted-foreground">{t('ai.consentGiven', { provider: user.aiPhotoConsentProvider })}</p>
          <LoadingButton type="button" variant="outline" className="w-full shrink-0 sm:w-auto" onClick={handleWithdraw} loading={withdrawing}>
            {t('ai.consentWithdraw')}
          </LoadingButton>
        </div>
      )}
      {hasSettings && (
        <div className="flex flex-col gap-3 border-t pt-4 sm:flex-row sm:items-center sm:justify-between">
          {user.hasAiKey ? <p className="text-sm text-muted-foreground">{t('ai.removeKeyHint')}</p> : <span />}
          <LoadingButton type="button" variant="outline" className="w-full shrink-0 bg-transparent text-destructive hover:text-destructive sm:w-auto dark:border-destructive dark:bg-transparent dark:text-foreground dark:hover:text-foreground" onClick={handleClear} loading={loading}>
            {user.hasAiKey ? t('ai.removeKey') : t('ai.resetDefaults')}
          </LoadingButton>
        </div>
      )}
    </SettingsCard>
  );
}
