import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate } from 'react-router';
import { useForm } from 'react-hook-form';
import { verifyEmail, resendVerification } from '@/api/auth';
import { useAuthStore } from '@/stores/authStore';
import { ApiError } from '@/api/client';
import { Form } from '@/components/ui/form';
import { LoadingButton } from '@/components/app/LoadingButton';
import { AuthCard, ErrorAlert, NoticeAlert, TextField } from '@/pages/Login/AuthCard';

type VerifyValues = { code: string };

export default function VerifyEmail() {
  const { t } = useTranslation('auth');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [loading, setLoading] = useState(false);
  const [resending, setResending] = useState(false);
  const navigate = useNavigate();
  // Register and Login pass the address along: a code "sent to your email"
  // left someone who mistyped it no way to notice. A reload keeps it (history
  // state); a direct visit falls back to the generic line.
  const location = useLocation();
  const state: unknown = location.state;
  const email = state && typeof state === 'object' && 'email' in state && typeof state.email === 'string' ? state.email : '';
  const { fetchUser } = useAuthStore();
  const form = useForm<VerifyValues>({ defaultValues: { code: '' } });

  const onSubmit = async ({ code }: VerifyValues) => {
    setError('');
    setLoading(true);
    try {
      const result = await verifyEmail({ code });
      if (result.ok) {
        await fetchUser();
        navigate('/dashboard');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('verifyEmail.verificationFailed'));
    }
    setLoading(false);
  };

  const handleResend = async () => {
    setError('');
    setSuccess('');
    setResending(true);
    try {
      const result = await resendVerification({});
      if (result.ok) setSuccess(t('verifyEmail.newCodeSent'));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('verifyEmail.couldNotResend'));
    }
    setResending(false);
  };

  return (
    <AuthCard title={t('verifyEmail.title')} description={email ? t('verifyEmail.descriptionWithEmail', { email }) : t('verifyEmail.description')}>
      {error && <ErrorAlert message={error} />}
      {success && <NoticeAlert message={success} />}
      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="flex flex-col gap-4">
          <TextField control={form.control} name="code" id="verification-code" label={t('verifyEmail.verificationCodeLabel')} required autoComplete="one-time-code" inputMode="numeric" />
          <LoadingButton type="submit" loading={loading} className="w-full">{t('verifyEmail.verify')}</LoadingButton>
        </form>
      </Form>
      <LoadingButton type="button" variant="outline" className="w-full" onClick={handleResend} loading={resending}>
        {t('verifyEmail.resendCode')}
      </LoadingButton>
    </AuthCard>
  );
}
