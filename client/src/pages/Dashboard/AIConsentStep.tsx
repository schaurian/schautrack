import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, Loader2, ShieldCheck } from 'lucide-react';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';

interface Props {
  providerName: string;
  /** Records the consent; the caller shows its view once it resolves. */
  onConsent?: () => Promise<void>;
  /** "Not now": leaves the AI view without consenting. */
  onDecline: () => void;
  testId: string;
}

/**
 * First use of an AI estimate: nothing is sent before the user agrees, once,
 * to send food photos and descriptions to the named provider (App Store 5.1.2,
 * GDPR Art. 7). One consent covers both, as on the server (one flag per
 * provider), so the wording names both whichever view asks first.
 */
export function AIConsentStep({ providerName, onConsent, onDecline, testId }: Props) {
  const { t } = useTranslation('dashboard');
  const [consenting, setConsenting] = useState(false);
  const [consentError, setConsentError] = useState(false);

  const handleConsent = async () => {
    if (!onConsent) return;
    setConsenting(true);
    setConsentError(false);
    try {
      await onConsent();
    } catch {
      setConsentError(true);
    } finally {
      setConsenting(false);
    }
  };

  return (
    <div className="flex flex-col gap-4" data-testid={testId}>
      <h3 className="text-base font-semibold">{t('aiPhoto.consentTitle')}</h3>
      <div className="flex gap-3 rounded-lg border bg-muted/40 p-4">
        <ShieldCheck className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div className="flex flex-col gap-2 text-sm">
          <p className="font-medium">{t('aiPhoto.consentNotice', { provider: providerName })}</p>
          <p className="text-muted-foreground">{t('aiPhoto.consentBody')}</p>
        </div>
      </div>
      {consentError && (
        <Alert variant="destructive">
          <AlertCircle aria-hidden="true" />
          <AlertDescription>{t('aiPhoto.consentFailed')}</AlertDescription>
        </Alert>
      )}
      <div className="flex flex-col gap-2 sm:flex-row-reverse">
        <Button type="button" className="sm:flex-1" onClick={handleConsent} disabled={consenting}>
          {consenting && <Loader2 className="animate-spin" aria-hidden="true" />}
          {t('aiPhoto.consentAccept')}
        </Button>
        <Button type="button" variant="outline" className="sm:flex-1" onClick={onDecline}>{t('aiPhoto.consentDecline')}</Button>
      </div>
    </div>
  );
}
