import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { useForm } from 'react-hook-form';
import { KeyRound } from 'lucide-react';
import { passkeyErrorMessage } from '@/lib/passkeyErrors';
import { login, reset2fa } from '@/api/auth';
import { getAuthInfo, passkeyLoginBegin, passkeyLoginFinish, type AuthInfo } from '@/api/passkeys';
import { useAuthStore } from '@/stores/authStore';
import { ApiError } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { LoadingButton } from '@/components/app/LoadingButton';
import { AuthCard, CaptchaImage, ErrorAlert, NoticeAlert, OrSeparator, TextField, authLinkClass } from './AuthCard';

type LoginValues = { email: string; password: string; token: string; captcha: string };
type ResetRequestValues = { email: string; password: string };
type ResetVerifyValues = { code: string };

/** Router state another page can hand to Login (ResetPassword after a reset). */
export type LoginNotice = { notice?: 'passwordUpdated' };

export default function Login() {
  const { t } = useTranslation('auth');
  const location = useLocation();
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(() =>
    (location.state as LoginNotice | null)?.notice === 'passwordUpdated' ? t('resetPassword.passwordUpdatedSuccess') : '',
  );
  const [loading, setLoading] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [requireToken, setRequireToken] = useState(false);
  const [canReset2fa, setCanReset2fa] = useState(false);
  const [captchaSvg, setCaptchaSvg] = useState('');
  const [captchaQuestion, setCaptchaQuestion] = useState('');
  const [resetMode, setResetMode] = useState<false | 'request' | 'verify'>(false);
  const [authInfo, setAuthInfo] = useState<AuthInfo | null>(null);
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { fetchUser } = useAuthStore();

  const form = useForm<LoginValues>({ defaultValues: { email: '', password: '', token: '', captcha: '' } });
  const resetRequestForm = useForm<ResetRequestValues>({ defaultValues: { email: '', password: '' } });
  const resetVerifyForm = useForm<ResetVerifyValues>({ defaultValues: { code: '' } });

  useEffect(() => {
    getAuthInfo().then(setAuthInfo).catch(() => {});
  }, []);

  // The notice was read into state above; drop it from history so a refresh
  // does not show it again.
  useEffect(() => {
    if ((location.state as LoginNotice | null)?.notice) navigate('.', { replace: true, state: null });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- mount-only: consume the hand-over once
  }, []);

  // Surface OIDC redirect failures (?error=...). Strip the param after
  // reading so a refresh doesn't show the same error again.
  useEffect(() => {
    const code = searchParams.get('error');
    if (!code) return;
    const msg = t('oidc.login.' + code, { defaultValue: t('oidc.login.generic') });
    setError(msg);
    const next = new URLSearchParams(searchParams);
    next.delete('error');
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams, t]);

  const handlePasskeyLogin = async () => {
    setPasskeyLoading(true);
    setError('');
    try {
      const options = await passkeyLoginBegin();
      // Loaded on use: only a passkey sign-in needs the WebAuthn helpers.
      const { startAuthentication } = await import('@simplewebauthn/browser');
      const credential = await startAuthentication({ optionsJSON: options });
      await passkeyLoginFinish(credential);
      await fetchUser();
      navigate('/dashboard');
    } catch (err) {
      setError(passkeyErrorMessage(err, 'authenticate', t, t('login.passkeyLoginFailed')));
    }
    setPasskeyLoading(false);
  };

  const onSubmit = async ({ email, password, token, captcha }: LoginValues) => {
    setError('');
    setSuccess('');
    setLoading(true);
    try {
      const result = await login({
        email, password,
        token: requireToken ? token : undefined,
        captcha: captchaSvg ? captcha : undefined,
      });
      if (result.requireToken) {
        setRequireToken(true);
        if (result.canReset2fa) setCanReset2fa(true);
        setLoading(false);
        return;
      }
      if (result.requireVerification) { navigate('/verify-email', { state: { email } }); return; }
      if (result.ok) { await fetchUser(); navigate('/dashboard'); }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        if (typeof err.data.captchaSvg === 'string') setCaptchaSvg(err.data.captchaSvg);
        if (typeof err.data.captchaQuestion === 'string') setCaptchaQuestion(err.data.captchaQuestion);
        if (err.data.requireCaptcha) form.setValue('captcha', '');
      } else { setError(t('login.couldNotLogIn')); }
      setLoading(false);
    }
  };

  const onResetRequest = async ({ email, password }: ResetRequestValues) => {
    setError('');
    setLoading(true);
    try {
      const result = await reset2fa({ step: 'request', email, password });
      if (result.ok) {
        setResetMode('verify');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('login.couldNotSendResetCode'));
    }
    setLoading(false);
  };

  const onResetVerify = async ({ code }: ResetVerifyValues) => {
    setError('');
    setLoading(true);
    try {
      const result = await reset2fa({ step: 'verify', code });
      if (result.ok) {
        setResetMode(false);
        setRequireToken(false);
        setCanReset2fa(false);
        form.setValue('token', '');
        setSuccess(result.message || t('login.twoFaRemovedSuccess'));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('login.couldNotVerifyCode'));
    }
    setLoading(false);
  };

  const backToLogin = (
    <button type="button" onClick={() => { setResetMode(false); setError(''); }} className={authLinkClass}>
      {t('login.backToLogin')}
    </button>
  );

  if (resetMode === 'request') {
    return (
      <AuthCard title={t('login.reset2faTitle')} description={t('login.reset2faRequestDescription')} footer={backToLogin}>
        {error && <ErrorAlert message={error} />}
        <Form {...resetRequestForm}>
          <form onSubmit={resetRequestForm.handleSubmit(onResetRequest)} className="flex flex-col gap-4">
            <TextField control={resetRequestForm.control} name="email" id="email" label={t('login.emailLabel')} type="email" required autoComplete="email" />
            <TextField control={resetRequestForm.control} name="password" id="password" label={t('login.passwordLabel')} type="password" required autoComplete="current-password" />
            <LoadingButton type="submit" loading={loading} className="w-full">{t('login.sendResetCode')}</LoadingButton>
          </form>
        </Form>
      </AuthCard>
    );
  }

  if (resetMode === 'verify') {
    return (
      <AuthCard title={t('login.reset2faTitle')} description={t('login.reset2faVerifyDescription')} footer={backToLogin}>
        {error && <ErrorAlert message={error} />}
        <Form {...resetVerifyForm}>
          <form onSubmit={resetVerifyForm.handleSubmit(onResetVerify)} className="flex flex-col gap-4">
            <TextField control={resetVerifyForm.control} name="code" id="verification-code" label={t('login.verificationCodeLabel')} required inputMode="numeric" maxLength={6} placeholder={t('login.verificationCodePlaceholder')} autoComplete="one-time-code" />
            <LoadingButton type="submit" loading={loading} className="w-full">{t('login.verifyAndRemove2fa')}</LoadingButton>
          </form>
        </Form>
      </AuthCard>
    );
  }

  const showAlternatives = !requireToken && authInfo && (authInfo.passkeysEnabled || authInfo.oidc);

  return (
    <AuthCard
      title={t('login.title')}
      footer={
        <>
          {!requireToken && <Link to="/forgot-password" className={authLinkClass}>{t('login.forgotPassword')}</Link>}
          {requireToken && canReset2fa && (
            <button
              type="button"
              onClick={() => {
                const { email, password } = form.getValues();
                resetRequestForm.reset({ email, password });
                setResetMode('request');
                setError('');
                setSuccess('');
              }}
              className={authLinkClass}
            >
              {t('login.lostAuthenticator')}
            </button>
          )}
          {requireToken && !canReset2fa && (
            <span className="inline-flex min-h-11 cursor-default items-center text-muted-foreground lg:min-h-0" title={t('login.lostAuthenticatorTitle')}>
              {t('login.lostAuthenticator')}
            </span>
          )}
          <Link to="/register" className={authLinkClass}>{t('login.createAccount')}</Link>
        </>
      }
    >
      {error && <ErrorAlert message={error} />}
      {success && <NoticeAlert message={success} />}

      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="flex flex-col gap-4">
          {!requireToken ? (
            <>
              <TextField control={form.control} name="email" id="email" label={t('login.emailLabel')} type="email" required autoComplete="email" />
              <TextField control={form.control} name="password" id="password" label={t('login.passwordLabel')} type="password" required autoComplete="current-password" />
              {captchaSvg && (
                <div className="flex flex-col gap-2">
                  <CaptchaImage svg={captchaSvg} alt={t('login.captchaAltText')} />
                  {captchaQuestion && (
                    <p className="text-sm text-muted-foreground">
                      {t('login.captchaFallbackQuestion', { question: captchaQuestion })}
                    </p>
                  )}
                  <TextField control={form.control} name="captcha" id="captcha" label={t('login.captchaLabel')} required autoComplete="off" />
                </div>
              )}
            </>
          ) : (
            <div className="flex flex-col gap-2">
              <TextField control={form.control} name="token" id="2fa-code" label={t('login.twoFactorCodeLabel')} type="text" required autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]*" />
              <p className="text-sm text-muted-foreground">{t('login.backupCodeHint')}</p>
            </div>
          )}
          <LoadingButton type="submit" loading={loading} className="w-full">
            {requireToken ? t('login.verify') : t('login.submit')}
          </LoadingButton>
        </form>
      </Form>

      {showAlternatives && (
        <>
          <OrSeparator label={t('login.or')} />
          <div className="flex flex-col gap-2">
            {authInfo.passkeysEnabled && (
              <LoadingButton type="button" variant="outline" className="w-full" loading={passkeyLoading} onClick={handlePasskeyLogin}>
                {!passkeyLoading && <KeyRound aria-hidden="true" />}
                {t('login.signInWithPasskey')}
              </LoadingButton>
            )}
            {authInfo.oidc && (
              <Button type="button" variant="outline" className="w-full"
                onClick={() => { window.location.href = '/auth/oidc/login'; }}>
                {authInfo.oidc.logo && (
                  <img src={authInfo.oidc.logo} alt="" className="size-5"
                    onError={(e) => { (e.currentTarget).style.display = 'none'; }} />
                )}
                {t('login.signInWithProvider', { provider: authInfo.oidc.label })}
              </Button>
            )}
          </div>
        </>
      )}
    </AuthCard>
  );
}
