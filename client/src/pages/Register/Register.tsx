import { useState, useEffect } from 'react';
import { useTranslation, Trans } from 'react-i18next';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { useForm, useWatch } from 'react-hook-form';
import { Check } from 'lucide-react';
import { register, getRegistrationInfo } from '@/api/auth';
import { getAuthInfo, type AuthInfo } from '@/api/passkeys';
import { useAuthStore } from '@/stores/authStore';
import { ApiError } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Form } from '@/components/ui/form';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { LoadingButton } from '@/components/app/LoadingButton';
import { AuthCard, CaptchaImage, ErrorAlert, NoticeAlert, OrSeparator, TextField, authLinkClass } from '@/pages/Login/AuthCard';

type RegisterValues = { email: string; password: string; confirmPassword: string; inviteCode: string; captcha: string };

const inlineLink = 'font-medium text-foreground underline underline-offset-4';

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
  // Instances with legal pages (ENABLE_LEGAL) require terms acceptance and a
  // separate explicit health-data consent (Art. 9(2)(a) GDPR) to register.
  const [legalEnabled, setLegalEnabled] = useState(false);
  const [legalAccepted, setLegalAccepted] = useState(false);
  const [healthConsent, setHealthConsent] = useState(false);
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
      if (info.legalEnabled) setLegalEnabled(true);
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
        legal_accepted: step === 'credentials' && legalEnabled ? legalAccepted : undefined,
        health_consent: step === 'credentials' && legalEnabled ? healthConsent : undefined,
      });
      if (result.requireInviteCode) { setRequireInvite(true); setLoading(false); return; }
      if (result.requireCaptcha && result.captchaSvg) { setCaptchaSvg(result.captchaSvg); setCaptchaQuestion(result.captchaQuestion || ''); setStep('captcha'); form.setValue('captcha', ''); setLoading(false); return; }
      if (result.requireVerification) { navigate('/verify-email'); return; }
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

  const loginLink = <Link to="/login" className={authLinkClass}>{t('register.alreadyHaveAccount')}</Link>;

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
    && (!email || !password || !confirmPassword || password !== confirmPassword || (legalEnabled && (!legalAccepted || !healthConsent)));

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
              {legalEnabled && (
                <div className="flex flex-col gap-3 text-sm">
                  <div className="flex items-start gap-3">
                    <Checkbox
                      id="consent-terms"
                      checked={legalAccepted}
                      onCheckedChange={(v) => setLegalAccepted(v === true)}
                      aria-label={t('register.consent.termsCheckboxAriaLabel')}
                      className="relative mt-0.5 after:absolute after:-inset-3.5 after:content-['']"
                    />
                    <Label htmlFor="consent-terms" className="block leading-snug font-normal text-muted-foreground">
                      <Trans
                        i18nKey="register.consent.termsText"
                        ns="auth"
                        components={{
                          termsLink: <Link to="/terms" target="_blank" rel="noopener noreferrer" className={inlineLink} />,
                          privacyLink: <Link to="/privacy" target="_blank" rel="noopener noreferrer" className={inlineLink} />,
                        }}
                      />
                    </Label>
                  </div>
                  <div className="flex items-start gap-3">
                    <Checkbox
                      id="consent-health"
                      checked={healthConsent}
                      onCheckedChange={(v) => setHealthConsent(v === true)}
                      aria-label={t('register.consent.healthCheckboxAriaLabel')}
                      className="relative mt-0.5 after:absolute after:-inset-3.5 after:content-['']"
                    />
                    <Label htmlFor="consent-health" className="block leading-snug font-normal text-muted-foreground">
                      {t('register.consent.healthText')}
                    </Label>
                  </div>
                </div>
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
          code to redeem, so the button stays hidden (also while the
          registration info is still loading, so it never flashes). */}
      {step === 'credentials' && infoLoaded && !requireInvite && authInfo?.oidc && (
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
