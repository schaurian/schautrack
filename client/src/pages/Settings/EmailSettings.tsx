import { useState } from 'react';
import { flushSync } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { AlertCircle } from 'lucide-react';
import { requestEmailChange } from '@/api/settings';
import { ApiError } from '@/api/client';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { LoadingButton } from '@/components/app/LoadingButton';

interface Props {
  currentEmail: string;
  /** Closes the dialog this form lives in, before navigating to the code page. */
  onClose?: () => void;
}

export default function EmailSettings({ currentEmail, onClose }: Props) {
  const { t } = useTranslation('settings');
  const navigate = useNavigate();
  const [newEmail, setNewEmail] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await requestEmailChange({ new_email: newEmail });
      if (res.ok) {
        // Close synchronously so the dialog's history entry is popped now,
        // then wait for that pop to land: navigating first would let the pop
        // undo the navigation.
        flushSync(() => onClose?.());
        await whenHistorySettled();
        navigate('/settings/email/verify');
        return;
      }
      setError(res.error || t('email.requestFailed'));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('email.requestFailed'));
    }
    setLoading(false);
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">{t('email.current', { email: currentEmail })}</p>
      {error && (
        <Alert variant="destructive">
          <AlertCircle />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <div className="flex flex-col gap-2">
        <Label htmlFor="new-email">{t('email.newEmailLabel')}</Label>
        <Input id="new-email" type="email" autoComplete="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} required data-autofocus />
      </div>
      <LoadingButton type="submit" className="w-full" loading={loading}>{t('email.submit')}</LoadingButton>
    </form>
  );
}
