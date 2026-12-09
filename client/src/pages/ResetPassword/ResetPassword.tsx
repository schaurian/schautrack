import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useNavigate } from 'react-router';
import { useForm } from 'react-hook-form';
import { resetPassword } from '@/api/auth';
import { ApiError } from '@/api/client';
import { Form } from '@/components/ui/form';
import { LoadingButton } from '@/components/app/LoadingButton';
import { AuthCard, ErrorAlert, TextField, authLinkClass } from '@/pages/Login/AuthCard';
import type { LoginNotice } from '@/pages/Login/Login';

type ResetValues = { code: string; password: string; confirmPassword: string };

/** What Forgot Password hands over: the address the code went to. */
export type ResetPasswordState = { email?: string };

export default function ResetPassword() {
  const { t } = useTranslation('auth');
  const [codeVerified, setCodeVerified] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const sentTo = (useLocation().state as ResetPasswordState | null)?.email;
  const form = useForm<ResetValues>({ defaultValues: { code: '', password: '', confirmPassword: '' } });

  const onSubmit = async ({ code, password, confirmPassword }: ResetValues) => {
    setError('');
    setLoading(true);

    try {
      if (!codeVerified) {
        const result = await resetPassword({ code });
        if (result.codeVerified) {
          setCodeVerified(true);
        }
      } else {
        await resetPassword({ password, confirm_password: confirmPassword });
        // Straight to Login, which shows the confirmation above its form, so
        // the user can sign in at once instead of waiting on a timer.
        const notice: LoginNotice = { notice: 'passwordUpdated' };
        navigate('/login', { replace: true, state: notice });
        return;
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('resetPassword.resetFailed'));
    }
    setLoading(false);
  };

  return (
    <AuthCard
      title={t('resetPassword.title')}
      // Where the code went, and a way to get another: the code expires and
      // mail gets lost. A new code needs the captcha again, so "Send a new
      // code" goes back to Forgot Password with the address filled in.
      description={codeVerified ? undefined : sentTo ? t('resetPassword.sentTo', { email: sentTo }) : t('resetPassword.sentToUnknown')}
      footer={
        <>
          <Link to="/login" className={authLinkClass}>{t('resetPassword.backToLogin')}</Link>
          {!codeVerified && (
            <Link to="/forgot-password" state={{ email: sentTo } satisfies ResetPasswordState} className={authLinkClass}>
              {t('resetPassword.sendNewCode')}
            </Link>
          )}
        </>
      }
    >
      {error && <ErrorAlert message={error} />}
      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="flex flex-col gap-4">
          {!codeVerified ? (
            <TextField control={form.control} name="code" id="reset-code" label={t('resetPassword.resetCodeLabel')} required autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]*" />
          ) : (
            <>
              <TextField control={form.control} name="password" id="new-password" label={t('resetPassword.newPasswordLabel')} type="password" required minLength={10} autoComplete="new-password" />
              <TextField control={form.control} name="confirmPassword" id="confirm-password" label={t('resetPassword.confirmPasswordLabel')} type="password" required autoComplete="new-password" />
            </>
          )}
          <LoadingButton type="submit" loading={loading} className="w-full">
            {codeVerified ? t('resetPassword.submitReset') : t('resetPassword.verifyCode')}
          </LoadingButton>
        </form>
      </Form>
    </AuthCard>
  );
}
