import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { AlertCircle, MailCheck } from 'lucide-react';
import { verifyEmailChange, cancelEmailChange } from '@/api/settings';
import { ApiError } from '@/api/client';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { LoadingButton } from '@/components/app/LoadingButton';

export default function VerifyEmailChange() {
  const { t } = useTranslation('auth');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await verifyEmailChange({ code });
      navigate('/account');
      return;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('verifyEmailChange.verificationFailed'));
    }
    setLoading(false);
  };

  const handleCancel = async () => {
    setCancelling(true);
    try {
      await cancelEmailChange();
    } finally {
      setCancelling(false);
    }
    navigate('/account');
  };

  return (
    <div className="flex justify-center py-8 lg:py-16">
      <Card className="w-full max-w-sm gap-4 shadow-none">
        <CardHeader className="gap-2">
          <div className="mb-1 grid size-10 place-items-center rounded-full border">
            <MailCheck className="size-5" aria-hidden="true" />
          </div>
          <CardTitle>
            <h1 className="text-2xl font-semibold tracking-tight">{t('verifyEmailChange.title')}</h1>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            {error && (
              <Alert variant="destructive">
                <AlertCircle />
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <div className="flex flex-col gap-2">
              <Label htmlFor="email-change-code">{t('verifyEmailChange.verificationCodeLabel')}</Label>
              <Input
                id="email-change-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                required
                autoComplete="one-time-code"
                inputMode="numeric"
                className="font-mono tabular-nums"
              />
            </div>
            <LoadingButton type="submit" loading={loading}>{t('verifyEmailChange.verify')}</LoadingButton>
            <LoadingButton type="button" variant="ghost" onClick={handleCancel} loading={cancelling}>
              {t('verifyEmailChange.cancel')}
            </LoadingButton>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
