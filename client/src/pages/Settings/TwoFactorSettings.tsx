import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, Check, CheckCircle2, Copy, Download } from 'lucide-react';
import { setup2fa, enable2fa, disable2fa, regenerateBackupCodes } from '@/api/settings';
import { ApiError } from '@/api/client';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { LoadingButton } from '@/components/app/LoadingButton';
import { useDialogCloseGuard } from '@/components/app/dialogCloseGuard';

interface Props {
  totpEnabled: boolean;
  onUpdate: () => void;
}

type Step = 'scan' | 'confirm' | 'backup';
const STEPS: Step[] = ['scan', 'confirm', 'backup'];

/** "1 Scan · 2 Enter the code · 3 Save your backup codes", with the current one marked. */
function StepList({ current }: { current: Step }) {
  const { t } = useTranslation('settings');
  const idx = STEPS.indexOf(current);
  const labels: Record<Step, string> = {
    scan: t('twofaSteps.scan'),
    confirm: t('twofaSteps.confirm'),
    backup: t('twofaSteps.backup'),
  };
  return (
    <ol className="flex flex-col gap-2 sm:flex-row sm:gap-4">
      {STEPS.map((s, i) => (
        <li
          key={s}
          aria-current={i === idx ? 'step' : undefined}
          className={cn('flex items-center gap-2 text-sm', i === idx ? 'font-medium text-foreground' : 'text-muted-foreground')}
        >
          <span
            aria-hidden="true"
            className={cn(
              'grid size-6 shrink-0 place-items-center rounded-full border text-xs tabular-nums',
              i < idx && 'border-foreground bg-foreground text-background',
              i === idx && 'border-foreground',
            )}
          >
            {i < idx ? <Check className="size-3.5" /> : i + 1}
          </span>
          {labels[s]}
        </li>
      ))}
    </ol>
  );
}

export default function TwoFactorSettings({ totpEnabled, onUpdate }: Props) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const [setupData, setSetupData] = useState<{ qrDataUrl: string; secret: string } | null>(null);
  const [step, setStep] = useState<Step>('scan');
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  // Codes from a fresh setup are step 3 of the wizard; regenerated ones are not.
  const [fromSetup, setFromSetup] = useState(false);
  const [regenLoading, setRegenLoading] = useState(false);
  // The codes are not shown again: closing the dialog over them asks first.
  useDialogCloseGuard(
    backupCodes
      ? { title: t('twofa.closeGuardTitle'), description: t('twofa.closeGuardDescription'), confirm: t('twofa.closeGuardConfirm') }
      : null,
  );

  const handleSetup = async () => {
    setError('');
    setSuccess('');
    setLoading(true);
    try {
      const res = await setup2fa();
      if (res.ok && res.qrDataUrl && res.secret) {
        setSetupData({ qrDataUrl: res.qrDataUrl, secret: res.secret });
        setStep('scan');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('twofa.setupFailed'));
    }
    setLoading(false);
  };

  const handleEnable = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await enable2fa({ token });
      if (res.ok) {
        setSetupData(null);
        setToken('');
        if (res.backupCodes) {
          setBackupCodes(res.backupCodes);
          setFromSetup(true);
          setSuccess(t('twofa.enabledWithCodes'));
        } else {
          setSuccess(t('twofa.enabledSuccess'));
        }
        onUpdate();
      } else {
        setError(res.error || t('twofa.invalidCode'));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('twofa.enableFailed'));
    }
    setLoading(false);
  };

  const handleDisable = async () => {
    setError('');
    setSuccess('');
    setLoading(true);
    try {
      const res = await disable2fa();
      if (res.ok) {
        setSuccess(t('twofa.disabled'));
        setBackupCodes(null);
        onUpdate();
      } else {
        setError(res.error || t('twofa.disableFailed'));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('twofa.disableFailed'));
    }
    setLoading(false);
  };

  const handleRegenerate = async () => {
    setError('');
    setRegenLoading(true);
    try {
      const res = await regenerateBackupCodes();
      if (res.ok && res.backupCodes) {
        setBackupCodes(res.backupCodes);
        setFromSetup(false);
        setSuccess(t('twofa.regenerated'));
      } else {
        setError(res.error || t('twofa.regenerateFailed'));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('twofa.regenerateFailed'));
    }
    setRegenLoading(false);
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* clipboard not available */ }
  };

  const handleDownloadCodes = () => {
    if (!backupCodes) return;
    const blob = new Blob([backupCodes.join('\n')], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'schautrack-backup-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCancel = () => {
    setSetupData(null);
    setToken('');
    setError('');
    setStep('scan');
  };

  const messages = (
    <>
      {error && (
        <Alert variant="destructive">
          <AlertCircle />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {success && !error && (
        <Alert>
          <CheckCircle2 />
          <AlertDescription>{success}</AlertDescription>
        </Alert>
      )}
    </>
  );

  // Step 3 (or a regenerate): the codes, shown once.
  if (backupCodes) {
    return (
      <div className="flex flex-col gap-4">
        {fromSetup && <StepList current="backup" />}
        {messages}
        <div className="flex flex-col gap-1">
          <p className="font-medium">{t('twofa.backupCodesTitle')}</p>
          <p className="text-sm text-muted-foreground">{t('twofa.backupCodesDescription')}</p>
        </div>
        <ul className="grid grid-cols-2 gap-2 rounded-lg border bg-muted p-3">
          {backupCodes.map((code) => (
            <li key={code}>
              <code className="block rounded bg-background px-2 py-1.5 text-center font-mono text-sm tabular-nums">{code}</code>
            </li>
          ))}
        </ul>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Button variant="outline" className="sm:flex-1" onClick={() => copy(backupCodes.join('\n'))}>
            {copied ? <Check /> : <Copy />}
            {copied ? t('twofa.copied') : t('twofa.copyAll')}
          </Button>
          <Button variant="outline" className="sm:flex-1" onClick={handleDownloadCodes}>
            <Download />
            {t('twofa.download')}
          </Button>
          <Button className="sm:flex-1" onClick={() => { setBackupCodes(null); setSuccess(''); }}>
            {t('twofa.done')}
          </Button>
        </div>
      </div>
    );
  }

  if (totpEnabled) {
    return (
      <div className="flex flex-col gap-4">
        {messages}
        <p className="flex items-center gap-2 text-sm">
          <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
          {t('twofa.enabledNotice')}
        </p>
        <LoadingButton variant="outline" className="w-full" onClick={handleRegenerate} loading={regenLoading}>
          {regenLoading ? t('twofa.regenerating') : t('twofa.regenerateBackupCodes')}
        </LoadingButton>
        <Separator />
        <LoadingButton type="button" variant="outline" className="w-full bg-transparent text-destructive hover:text-destructive dark:border-destructive dark:bg-transparent dark:text-foreground dark:hover:text-foreground" loading={loading} onClick={handleDisable}>
          {t('twofa.disableButton')}
        </LoadingButton>
      </div>
    );
  }

  if (setupData && step === 'scan') {
    return (
      <div className="flex flex-col gap-4">
        <StepList current="scan" />
        {messages}
        <p className="text-sm text-muted-foreground">{t('twofa.scanQr')}</p>
        {/* QR must be dark-on-light to scan, in either theme. */}
        <div className="mx-auto rounded-lg bg-white p-3">
          <img src={setupData.qrDataUrl} alt={t('twofa.qrAlt')} className="size-48" />
        </div>
        <div className="flex items-center gap-2">
          <code className="min-w-0 flex-1 break-all rounded-md bg-muted px-3 py-2 font-mono text-sm">{setupData.secret}</code>
          <Button variant="outline" size="icon" onClick={() => copy(setupData.secret)} aria-label={copied ? t('twofa.copied') : t('twofa.copy')}>
            {copied ? <Check /> : <Copy />}
          </Button>
        </div>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button type="button" variant="ghost" onClick={handleCancel}>{t('twofa.cancel')}</Button>
          <Button type="button" onClick={() => setStep('confirm')}>{tc('stepUp.continue')}</Button>
        </div>
      </div>
    );
  }

  if (setupData) {
    return (
      <form onSubmit={handleEnable} className="flex flex-col gap-4">
        <StepList current="confirm" />
        {messages}
        <div className="flex flex-col gap-2">
          <Label htmlFor="totp-code">{t('twofa.verificationCodeLabel')}</Label>
          <Input
            id="totp-code"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder={t('twofa.verificationCodePlaceholder')}
            className="font-mono tabular-nums"
            required
            data-autofocus
          />
        </div>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button type="button" variant="ghost" onClick={() => setStep('scan')}>{tc('ui.back')}</Button>
          <LoadingButton type="submit" loading={loading}>{t('twofa.activate')}</LoadingButton>
        </div>
      </form>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {messages}
      <StepList current="scan" />
      <LoadingButton className="w-full" onClick={handleSetup} loading={loading}>{t('twofa.setupButton')}</LoadingButton>
    </div>
  );
}
