import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { useForm, useWatch } from 'react-hook-form';
import { Check } from 'lucide-react';
import { register, getRegistrationInfo } from '@/api/auth';
import { getAuthInfo, type AuthInfo } from '@/api/passkeys';
import { useAuthStore } from '@/stores/authStore';
import { ApiError } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { Skeleton } from '@/components/ui/skeleton';
import { LoadingButton } from '@/components/app/LoadingButton';
import { AuthCard, CaptchaImage, ErrorAlert, NoticeAlert, OrSeparator, TextField, authLinkClass } from '@/pages/Login/AuthCard';

type RegisterValues = { email: string; password: string; confirmPassword: string; inviteCode: string; captcha: string };


export default function Register() {
  const { t } = useTranslation('auth');
  const [searchParams] = useSearchParams();
  const [captchaSvg, setCaptchaSvg] = useState('');
  const [captchaQuestion, setCaptchaQuestion] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState<'credentials' | 'captcha'>('credentials');
  const [infoLoaded, setInfoLoaded] = useState(false);
  const [requireInvite, setRequireInvite] = useState(false);
  const [registrationDisabled, setRegistrationDisabled] = useState(false);
  const [authInfo, setAuthInfo] = useState<AuthInfo | null>(null);
  const navigate = useNavigate();
  const { fetchUser } = useAuthStore();

  const form = useForm<RegisterValues>({
    mode: 'onTouched',
    defaultValues: { email: '', password: '', confirmPassword: '', inviteCode: searchParams.get('invite') || '', captcha: '' },
  });
  const [email, password, confirmPassword] = useWatch({ control: form.control, name: ['email', 'password', 'confirmPassword'] });
  const confirmTouched = !!form.formState.touchedFields.confirmPassword;
  const passwordsMatch = !!confirmPassword && password === confirmPassword;

  useEffect(() => {
    getRegistrationInfo().then((info) => {
      if (!info.registrationEnabled) setRegistrationDisabled(true);
      else if (info.inviteRequired) setRequireInvite(true);
    }).catch(() => {}).finally(() => setInfoLoaded(true));
    getAuthInfo().then(setAuthInfo).catch(() => {});
  }, []);

  const onSubmit = async ({ email, password, confirmPassword, inviteCode, captcha }: RegisterValues) => {
    setError('');
    if (step === 'credentials' && password !== confirmPassword) {
      setError(t('register.passwordsDoNotMatch'));
      return;
    }
    setLoading(true);
    try {
      const result = await register({
        step,
        email: step === 'credentials' ? email : undefined,
        password: step === 'credentials' ? password : undefined,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        captcha: step === 'captcha' ? captcha : undefined,
        invite_code: step === 'credentials' ? inviteCode : undefined,
      });
      if (result.requireInviteCode) { setRequireInvite(true); setLoading(false); return; }
      if (result.requireCaptcha && result.captchaSvg) { setCaptchaSvg(result.captchaSvg); setCaptchaQuestion(result.captchaQuestion || ''); setStep('captcha'); form.setValue('captcha', ''); setLoading(false); return; }
      if (result.requireVerification) { navigate('/verify-email', { state: { email } }); return; }
      if (result.ok) { await fetchUser(); navigate('/dashboard'); }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        if (typeof err.data.captchaSvg === 'string') setCaptchaSvg(err.data.captchaSvg);
        if (typeof err.data.captchaQuestion === 'string') setCaptchaQuestion(err.data.captchaQuestion);
        if (err.data.requireInviteCode) setRequireInvite(true);
      } else {
        setError(t('register.couldNotRegister'));
      }
      setLoading(false);
    }
  };

  // The question, then the action: "Already have an account? Sign in", with
  // only "Sign in" as the link (the question alone read as a dead label).
  const loginLink = (
    <p className="text-muted-foreground">
      {t('register.alreadyHaveAccount')}{' '}
      <Link to="/login" className={authLinkClass}>{t('register.signIn')}</Link>
    </p>
  );

  if (registrationDisabled) {
    return (
      <AuthCard title={t('register.title')} footer={loginLink}>
        <NoticeAlert tone="info" message={t('register.registrationDisabled')} />
      </AuthCard>
    );
  }

  if (!infoLoaded) {
    return (
      <AuthCard title={t('register.title')} footer={loginLink}>
        <div className="flex flex-col gap-4" role="status" aria-busy="true" aria-label={t('ui.loading', { ns: 'common' })}>
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex flex-col gap-2">
              <Skeleton className="h-4 w-24" />
              <Skeleton className="h-11 w-full lg:h-9" />
            </div>
          ))}
          <Skeleton className="h-11 w-full lg:h-9" />
        </div>
      </AuthCard>
    );
  }

  const continueDisabled = step === 'credentials'
    && (!email || !password || !confirmPassword || password !== confirmPassword);

  return (
    <AuthCard title={t('register.title')} footer={loginLink}>
      {error && <ErrorAlert message={error} />}

      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="flex flex-col gap-4">
          {step === 'credentials' ? (
            <>
              <TextField control={form.control} name="email" id="email" label={t('register.emailLabel')} type="email" required autoComplete="email" />
              <TextField control={form.control} name="password" id="password" label={t('register.passwordLabel')} type="password" required autoComplete="new-password" minLength={10} placeholder={t('register.passwordPlaceholder')}
                rules={{ deps: ['confirmPassword'] }} />
              <TextField
                control={form.control}
                name="confirmPassword"
                id="confirm-password"
                label={t('register.confirmPasswordLabel')}
                type="password"
                required
                autoComplete="new-password"
                // An empty confirm is the native `required`'s job; the message is only for a real mismatch.
                rules={{ validate: (v, all) => !v || v === all.password || t('register.passwordsDoNotMatch') }}
                data-status={confirmTouched && passwordsMatch ? 'success' : undefined}
                adornment={confirmTouched && passwordsMatch ? <Check className="size-4" aria-hidden="true" data-testid="confirm-password-match" /> : undefined}
              />
              {requireInvite && (
                <TextField control={form.control} name="inviteCode" id="invite-code" label={t('register.inviteCodeLabel')} required placeholder={t('register.inviteCodePlaceholder')} />
              )}
            </>
          ) : (
            <div className="flex flex-col gap-2">
              <CaptchaImage svg={captchaSvg} alt={t('register.captchaAltText')} />
              {captchaQuestion && (
                <p className="text-sm text-muted-foreground">
                  {t('register.captchaFallbackQuestion', { question: captchaQuestion })}
                </p>
              )}
              <TextField control={form.control} name="captcha" id="captcha" label={t('register.captchaLabel')} required autoComplete="off" />
            </div>
          )}
          <div className="flex flex-col gap-2">
            <LoadingButton
              type="submit"
              loading={loading}
              disabled={continueDisabled}
              className="w-full"
              aria-describedby={continueDisabled ? 'register-hint' : undefined}
            >
              {step === 'credentials' ? t('register.continue') : t('register.submit')}
            </LoadingButton>
            {continueDisabled && (
              <p id="register-hint" className="text-center text-sm text-muted-foreground">{t('registerFlow.hint')}</p>
            )}
          </div>
        </form>
      </Form>

      {/* Invite-only instances register by invite code: an SSO sign-up has no
          code to redeem, so the button stays hidden. (Until the registration
          info is in, the page is a skeleton, so it never flashes.) */}
      {step === 'credentials' && !requireInvite && authInfo?.oidc && (
        <>
          <OrSeparator label={t('register.or')} />
          <Button type="button" variant="outline" className="w-full"
            onClick={() => { window.location.href = '/auth/oidc/login'; }}>
            {authInfo.oidc.logo && (
              <img src={authInfo.oidc.logo} alt="" className="size-5"
                onError={(e) => { (e.currentTarget).style.display = 'none'; }} />
            )}
            {t('register.signUpWithProvider', { provider: authInfo.oidc.label })}
          </Button>
        </>
      )}
    </AuthCard>
  );
}
