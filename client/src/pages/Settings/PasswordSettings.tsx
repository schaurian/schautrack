import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, CheckCircle2 } from 'lucide-react';
import { savePassword } from '@/api/settings';
import { ApiError } from '@/api/client';
import { useToastStore } from '@/stores/toastStore';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { LoadingButton } from '@/components/app/LoadingButton';

/** The server's rule for a new password (the same one sign-up states). */
export const MIN_PASSWORD_LENGTH = 10;

/** Update Password only once both fields hold a long-enough password (a mismatch still gets its message on submit). */
export function canSubmitPassword(newPw: string, confirm: string): boolean {
  return newPw.length >= MIN_PASSWORD_LENGTH && confirm.length > 0;
}

export default function PasswordSettings() {
  const { t } = useTranslation('settings');
  const [newPw, setNewPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [loading, setLoading] = useState(false);
  // On by default: a password change after a compromise should also cut off
  // any API token the intruder minted. Unticking keeps scripts working.
  const [revokeTokens, setRevokeTokens] = useState(true);
  const revokeId = useId();
  const addToast = useToastStore((s) => s.addToast);

  const handleSubmit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    // Validate locally before triggering step-up — no point making the user
    // re-authenticate just to find out the new passwords don't match.
    if (newPw !== confirm) {
      setError(t('password.mismatch'));
      return;
    }
    setLoading(true);
    try {
      await savePassword({ new_password: newPw, confirm_password: confirm, revoke_api_tokens: revokeTokens });
      setSuccess(t('password.updated'));
      setNewPw('');
      setConfirm('');
      addToast('success', t('password.updatedToast'));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('password.failed'));
    }
    setLoading(false);
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col gap-4">
      {error && (
        <Alert variant="destructive">
          <AlertCircle />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {success && (
        <Alert>
          <CheckCircle2 />
          <AlertDescription>{success}</AlertDescription>
        </Alert>
      )}
      {/*
        autoComplete="new-password" tells password managers these aren't
        login fields — without the hint they may try to autofill a stored
        credential (especially when the step-up modal opens on top of this
        form, with its own current-password field).
      */}
      <div className="flex flex-col gap-2">
        <Label htmlFor="new-password">{t('password.newLabel')}</Label>
        <Input id="new-password" type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} required minLength={MIN_PASSWORD_LENGTH} autoComplete="new-password" aria-describedby="new-password-rules" data-autofocus />
        <p id="new-password-rules" className="text-xs text-muted-foreground">{t('password.rules', { min: MIN_PASSWORD_LENGTH })}</p>
      </div>
      <div className="flex flex-col gap-2">
        <Label htmlFor="confirm-new-password">{t('password.confirmLabel')}</Label>
        <Input id="confirm-new-password" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required autoComplete="new-password" />
      </div>
      <div className="flex items-start gap-3">
        <Checkbox id={revokeId} className="mt-0.5" checked={revokeTokens} onCheckedChange={(v) => setRevokeTokens(v === true)} />
        <Label htmlFor={revokeId} className="cursor-pointer leading-snug font-normal">{t('password.revokeTokens')}</Label>
      </div>
      <LoadingButton type="submit" className="w-full" loading={loading} disabled={!canSubmitPassword(newPw, confirm)}>{t('password.submit')}</LoadingButton>
    </form>
  );
}
