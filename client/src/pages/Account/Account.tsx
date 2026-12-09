import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  Bug,
  Code,
  Download,
  Fingerprint,
  KeyRound,
  LogOut,
  Mail,
  ShieldCheck,
  Shield,
  Upload,
  LogIn,
} from 'lucide-react';
import { useRequireAuth } from '@/hooks/useAuth';
import { useLogout } from '@/hooks/useLogout';
import { useAuthStore } from '@/stores/authStore';
import { useToastStore } from '@/stores/toastStore';
import { getSettings, exportData } from '@/api/settings';
import { getAuthInfo } from '@/api/passkeys';
import { cn } from '@/lib/utils';
import { Button, buttonVariants } from '@/components/ui/button';
import { PageHeader } from '@/components/app/PageHeader';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import { ErrorState } from '@/components/app/ErrorState';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import EmailSettings from '../Settings/EmailSettings';
import PasswordSettings from '../Settings/PasswordSettings';
import TwoFactorSettings from '../Settings/TwoFactorSettings';
import PasskeySettings from '../Settings/PasskeySettings';
import OIDCSettings from '../Settings/OIDCSettings';
import ApiTokenSettings from '../Settings/ApiTokenSettings';
import ReportIssueCard from '../Settings/ReportIssueCard';
import { SettingsSection } from '../Settings/SettingsSection';
import { AccountRow, RowGroup } from './AccountRow';
import ImportData from './ImportData';
import { passkeyRowValue } from '@/lib/scopes';

type DialogId = 'email' | 'password' | 'twofa' | 'passkeys' | 'sso' | 'tokens' | 'import' | 'report';

/**
 * Identity, credentials and data ownership, as grouped rows. Each row opens
 * its form in a ResponsiveDialog. Split from Settings so that page stays about
 * tracking — the things tuned while using the app.
 *
 * This is also the app's single logout.
 */
export default function Account() {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const doLogout = useLogout();
  const { isLoading: authLoading } = useRequireAuth();
  const isAdmin = useAuthStore((s) => s.isAdmin);
  // /api/me carries the live passkey count; the settings payload does not.
  const passkeyCount = useAuthStore((s) => s.user?.passkeyCount ?? 0);
  const queryClient = useQueryClient();
  const [open, setOpen] = useState<DialogId | null>(null);
  const [exportLoading, setExportLoading] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const addToast = useToastStore((s) => s.addToast);

  // The OIDC link flow redirects back here with ?error=/?success=; show them
  // as toasts then strip the params so a refresh doesn't replay them.
  useEffect(() => {
    const errorCode = searchParams.get('error');
    const successCode = searchParams.get('success');
    if (!errorCode && !successCode) return;
    if (errorCode) {
      const msg = t('oidc.errors.' + errorCode, { defaultValue: t('oidc.genericError') });
      addToast('error', msg);
    }
    if (successCode) {
      const msg = t('oidc.success.' + successCode, { defaultValue: '' });
      if (msg) addToast('success', msg);
    }
    const next = new URLSearchParams(searchParams);
    next.delete('error');
    next.delete('success');
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams, addToast, t]);

  // Same query key as Settings — the cache is shared, so moving between the two
  // pages costs no extra fetch.
  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });
  const { data: authInfo } = useQuery({ queryKey: ['authInfo'], queryFn: getAuthInfo, staleTime: 5 * 60_000 });

  // Server feedback from a form-post redirect becomes a toast, once per message.
  const shownFeedback = useRef(new Set<string>());
  useEffect(() => {
    for (const fb of [data?.passwordFeedback, data?.emailFeedback, data?.importFeedback]) {
      if (!fb || shownFeedback.current.has(fb.message)) continue;
      shownFeedback.current.add(fb.message);
      addToast(fb.type === 'error' ? 'error' : 'success', fb.message);
    }
  }, [data?.passwordFeedback, data?.emailFeedback, data?.importFeedback, addToast]);

  const header = <PageHeader title={tc('nav.account')} description={t('accountSections.description')} />;

  if (isError && !data) {
    return (
      <div className="mx-auto w-full max-w-3xl" data-testid="account-page">
        {header}
        <ErrorState error={error} onRetry={() => refetch()} retrying={isFetching} />
      </div>
    );
  }

  if (authLoading || isLoading || !data) {
    return (
      <div className="mx-auto w-full max-w-3xl">
        <PageSkeleton variant="list" />
      </div>
    );
  }

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['settings'] });
    useAuthStore.getState().fetchUser();
  };

  const handleExport = async () => {
    setExportLoading(true);
    try {
      await exportData();
    } catch {
      // step-up cancellation lands here as ApiError(403). Quiet failure.
    }
    setExportLoading(false);
  };

  const user = data.user;
  // An SSO-only account has no local credentials to manage here.
  const localAuth = user.authMethod !== 'oidc';
  const close = () => setOpen(null);
  const dialog = (id: DialogId) => ({ open: open === id, onOpenChange: (o: boolean) => setOpen(o ? id : null) });

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col" data-testid="account-page">
      {header}

      <div className="flex flex-col gap-8 pt-4 pb-8 lg:pt-0">
        <SettingsSection id="profile" title={t('accountSections.profile')}>
          <RowGroup>
            {localAuth ? (
              <AccountRow icon={Mail} label={t('email.heading')} value={user.email} onClick={() => setOpen('email')} />
            ) : (
              <AccountRow icon={Mail} label={user.email} />
            )}
          </RowGroup>
        </SettingsSection>

        {localAuth && (
          <SettingsSection id="security" title={t('accountSections.security')}>
            <RowGroup>
              <AccountRow icon={KeyRound} label={t('password.heading')} onClick={() => setOpen('password')} />
              <AccountRow
                icon={ShieldCheck}
                label={t('twofa.heading')}
                value={user.totpEnabled ? tc('ui.on') : tc('ui.off')}
                onClick={() => setOpen('twofa')}
              />
              {authInfo?.passkeysEnabled && (
                <AccountRow
                  icon={Fingerprint}
                  label={t('passkey.heading')}
                  value={passkeyRowValue(passkeyCount, t)}
                  onClick={() => setOpen('passkeys')}
                />
              )}
              {authInfo?.oidc && (
                <AccountRow
                  icon={LogIn}
                  label={t('oidc.heading')}
                  value={user.oidcLinked ? t('link.linked') : t('accountSections.notLinked')}
                  onClick={() => setOpen('sso')}
                />
              )}
            </RowGroup>
          </SettingsSection>
        )}

        {/* API tokens sit outside the local-auth block: they are credentials
            for the public API, and an OIDC-only account needs them just as
            much as a password account does. */}
        <SettingsSection id="developer" title={t('accountSections.developer')}>
          <RowGroup>
            <AccountRow icon={Code} label={t('apiTokens.heading')} onClick={() => setOpen('tokens')} />
          </RowGroup>
        </SettingsSection>

        <SettingsSection id="data" title={t('accountSections.data')}>
          <RowGroup>
            <AccountRow
              icon={Download}
              label={t('data.exportButton')}
              description={t('data.exportDescription')}
              loading={exportLoading}
              onClick={handleExport}
            />
            <AccountRow
              icon={Upload}
              label={t('data.importLabel')}
              description={t('data.importDescription')}
              onClick={() => setOpen('import')}
              data-testid="import-row"
            />
          </RowGroup>
        </SettingsSection>

        <SettingsSection id="support" title={t('accountSections.support')}>
          <RowGroup>
            <AccountRow icon={Bug} label={t('reportIssue.title')} onClick={() => setOpen('report')} />
          </RowGroup>
        </SettingsSection>

        {isAdmin && (
          <SettingsSection id="admin" title={t('accountSections.admin')}>
            <RowGroup>
              <AccountRow icon={Shield} label={t('accountSections.adminLink')} to="/admin" data-testid="admin-panel-link" />
            </RowGroup>
          </SettingsSection>
        )}

        <SettingsSection id="danger" title={t('accountSections.danger')}>
          <div className="flex flex-col gap-3 rounded-xl border border-destructive/50 p-4 lg:p-6">
            <p className="text-sm text-muted-foreground">{t('danger.description')}</p>
            <Link
              to="/delete"
              className={cn(buttonVariants({ variant: 'outline' }), 'w-full border-destructive bg-transparent text-destructive hover:bg-destructive hover:text-destructive-foreground sm:w-auto sm:self-start dark:border-destructive dark:bg-transparent dark:text-foreground dark:hover:bg-destructive dark:hover:text-destructive-foreground')}
            >
              {t('danger.deleteAccount')}
            </Link>
          </div>
        </SettingsSection>

        <Button variant="outline" size="lg" className="w-full" onClick={doLogout}>
          <LogOut />
          {t('account.logout')}
        </Button>
      </div>

      <ResponsiveDialog {...dialog('email')} title={t('email.heading')}>
        <EmailSettings currentEmail={user.email} onClose={close} />
      </ResponsiveDialog>
      <ResponsiveDialog {...dialog('password')} title={t('password.heading')}>
        <PasswordSettings />
      </ResponsiveDialog>
      <ResponsiveDialog {...dialog('twofa')} title={t('twofa.heading')}>
        <TwoFactorSettings totpEnabled={user.totpEnabled} onUpdate={refresh} />
      </ResponsiveDialog>
      {authInfo?.passkeysEnabled && (
        <ResponsiveDialog {...dialog('passkeys')} title={t('passkey.heading')}>
          <PasskeySettings onUpdate={refresh} />
        </ResponsiveDialog>
      )}
      {authInfo?.oidc && (
        <ResponsiveDialog {...dialog('sso')} title={t('oidc.heading')}>
          <OIDCSettings provider={authInfo.oidc} linked={user.oidcLinked || false} onUpdate={refresh} />
        </ResponsiveDialog>
      )}
      <ResponsiveDialog {...dialog('tokens')} title={t('apiTokens.heading')}>
        <ApiTokenSettings />
      </ResponsiveDialog>
      <ResponsiveDialog {...dialog('import')} title={t('data.importLabel')}>
        <ImportData onImported={refresh} />
      </ResponsiveDialog>
      <ResponsiveDialog {...dialog('report')} title={t('reportIssue.title')}>
        <ReportIssueCard />
      </ResponsiveDialog>
    </div>
  );
}
