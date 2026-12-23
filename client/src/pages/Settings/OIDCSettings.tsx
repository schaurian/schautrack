import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/client';
import type { AuthInfo } from '@/api/passkeys';
import { useAuthStore } from '@/stores/authStore';
import { useToastStore } from '@/stores/toastStore';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';

interface Props {
  /** The configured provider (from /api/auth/info). */
  provider: NonNullable<AuthInfo['oidc']>;
  linked: boolean;
  onUpdate: () => void;
}

/** Link or unlink the single sign-on provider. Unlinking asks first. */
export default function OIDCSettings({ provider, linked, onUpdate }: Props) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const addToast = useToastStore((s) => s.addToast);
  const fetchUser = useAuthStore((s) => s.fetchUser);

  const handleLink = async () => {
    // Linking adds a way to sign in, so the server gates it like any other
    // credential change: a POST with the CSRF token behind step-up (api()
    // opens the step-up modal on 403 and retries). It answers with the
    // provider URL; the full-page redirect follows. Return to /account, the
    // page that shows this row and its ?error=/?success= toast.
    try {
      const res = await api<{ url?: string }>('/auth/oidc/link', {
        method: 'POST',
        body: JSON.stringify({ next: '/account' }),
      });
      // When step-up was needed, the step-up modal closes as this resolves,
      // and its close pops the history entry it pushed (useOverlayHistory).
      // A history.back() that lands while the redirect below is still loading
      // cancels it (net::ERR_ABORTED), so the IdP never opened. Await the pop
      // first, as useOverlayHistory asks of every navigation after a close.
      await whenHistorySettled();
      if (res.url) window.location.href = res.url;
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('oidc.genericError'));
    }
  };

  const handleUnlink = async () => {
    try {
      const settingsData = await api<{ oidcAccounts?: { id: number; provider: string }[] }>('/api/settings');
      const account = settingsData.oidcAccounts?.[0];
      if (!account) {
        addToast('error', t('oidc.accountNotFound'));
        return;
      }
      await api('/settings/oidc/unlink', {
        method: 'POST',
        body: JSON.stringify({ id: account.id }),
      });
      addToast('success', t('oidc.unlinked', { label: provider.label }));
      fetchUser();
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('oidc.unlinkFailed'));
    }
  };

  return (
    <div className="flex items-center gap-3 rounded-lg border p-3">
      {provider.logo && (
        <img
          src={provider.logo}
          alt=""
          className="size-6 shrink-0"
          onError={(e) => { e.currentTarget.style.display = 'none'; }}
        />
      )}
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <span className="truncate font-medium">{provider.label}</span>
        <span>
          <Badge variant={linked ? 'secondary' : 'outline'}>{linked ? t('link.linked') : t('accountSections.notLinked')}</Badge>
        </span>
      </div>
      {linked ? (
        <Button variant="outline" size="sm" className="bg-transparent text-destructive hover:text-destructive dark:border-destructive dark:bg-transparent dark:text-foreground dark:hover:text-foreground" onClick={() => setConfirmOpen(true)}>
          {t('oidc.unlink')}
        </Button>
      ) : (
        <Button size="sm" onClick={() => { void handleLink(); }}>{t('oidc.link')}</Button>
      )}

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('confirmUnlink.title', { provider: provider.label })}</AlertDialogTitle>
            <AlertDialogDescription>{t('confirmUnlink.body')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{tc('ui.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleUnlink}>{t('confirmUnlink.confirm')}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
