import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useNavigate } from 'react-router';
import { useForm } from 'react-hook-form';
import { RotateCw } from 'lucide-react';
import { forgotPassword, getCaptcha } from '@/api/auth';
import { ApiError } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { Skeleton } from '@/components/ui/skeleton';
import { LoadingButton } from '@/components/app/LoadingButton';
import type { ResetPasswordState } from '@/pages/ResetPassword/ResetPassword';
import { AuthCard, CaptchaImage, ErrorAlert, TextField, authLinkClass } from '@/pages/Login/AuthCard';

type ForgotValues = { email: string; captcha: string };

export default function ForgotPassword() {
  const { t } = useTranslation('auth');
  const [captchaSvg, setCaptchaSvg] = useState('');
  const [captchaQuestion, setCaptchaQuestion] = useState('');
  const [captchaState, setCaptchaState] = useState<'loading' | 'ready' | 'failed'>('loading');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  // "Send a new code" on Reset Password comes back here with the address filled in.
  const back = useLocation().state as ResetPasswordState | null;
  const form = useForm<ForgotValues>({ defaultValues: { email: back?.email ?? '', captcha: '' } });

  const loadCaptcha = useCallback(() => {
    setCaptchaState('loading');
    getCaptcha()
      .then((data) => { setCaptchaSvg(data.svg); setCaptchaQuestion(data.question || ''); setCaptchaState('ready'); })
      .catch(() => setCaptchaState('failed'));
  }, []);

  // Mount-only: re-fetching on a language change would swap the captcha under the user.
  useEffect(() => { loadCaptcha(); }, [loadCaptcha]);

  const onSubmit = async ({ email, captcha }: ForgotValues) => {
    setError('');
    setLoading(true);

    try {
      await forgotPassword({ email, captcha });
      // Reset Password says where the code went and offers to send a new one.
      const sent: ResetPasswordState = { email };
      navigate('/reset-password', { state: sent });
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        if (err.data.captchaSvg) { setCaptchaSvg(err.data.captchaSvg as string); setCaptchaState('ready'); }
        if (err.data.captchaQuestion) setCaptchaQuestion(err.data.captchaQuestion as string);
      } else {
        setError(t('forgotPassword.requestFailed'));
      }
      form.setValue('captcha', '');
      setLoading(false);
    }
  };

  return (
    <AuthCard
      title={t('forgotPassword.title')}
      footer={<Link to="/login" className={authLinkClass}>{t('login.backToLogin')}</Link>}
    >
      {error && <ErrorAlert message={error} />}
      {captchaState === 'failed' && (
        <ErrorAlert
          message={t('forgotPassword.failedToLoadCaptcha')}
          action={
            <Button type="button" variant="outline" size="sm" className="mt-1 text-foreground" onClick={loadCaptcha}>
              <RotateCw aria-hidden="true" />
              {t('ui.errorState.retry', { ns: 'common' })}
            </Button>
          }
        />
      )}
      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="flex flex-col gap-4">
          <TextField control={form.control} name="email" id="email" label={t('forgotPassword.emailLabel')} type="email" required autoComplete="email" />
          {captchaState === 'loading' && (
            <div className="flex flex-col gap-2" role="status" aria-busy="true" aria-label={t('ui.loading', { ns: 'common' })}>
              <Skeleton className="mx-auto h-[50px] w-[150px]" />
              <Skeleton className="h-4 w-20" />
              <Skeleton className="h-11 w-full lg:h-9" />
            </div>
          )}
          {captchaState === 'ready' && captchaSvg && (
            <div className="flex flex-col gap-2">
              <CaptchaImage svg={captchaSvg} alt={t('forgotPassword.captchaAltText')} />
              {captchaQuestion && (
                <p className="text-sm text-muted-foreground">
                  {t('forgotPassword.captchaFallbackQuestion', { question: captchaQuestion })}
                </p>
              )}
              <TextField control={form.control} name="captcha" id="captcha" label={t('forgotPassword.captchaLabel')} required autoComplete="off" />
            </div>
          )}
          <LoadingButton type="submit" loading={loading} className="w-full">
            {t('forgotPassword.sendResetCode')}
          </LoadingButton>
        </form>
      </Form>
    </AuthCard>
  );
}
