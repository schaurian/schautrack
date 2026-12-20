import { useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate } from 'react-router';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useRequireAdmin } from '@/hooks/useAuth';
import { getAdminData } from '@/api/admin';
import { useToastStore } from '@/stores/toastStore';
import { PageHeader } from '@/components/app/PageHeader';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import { ErrorState } from '@/components/app/ErrorState';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { AdminUserSort } from '@/types';
import AdminUsers from './AdminUsers';
import AdminInvites from './AdminInvites';
import AdminSettings, { type SettingMeta } from './AdminSettings';

const TABS = ['users', 'invites', 'settings'] as const;
type Tab = (typeof TABS)[number];

/** The tab named by the URL hash (#users, #invites, #settings); Users otherwise. */
function tabFromHash(hash: string): Tab {
  const name = hash.replace(/^#/, '');
  return (TABS as readonly string[]).includes(name) ? (name as Tab) : 'users';
}

export default function Admin() {
  const { t } = useTranslation('settings');
  const { user, isAdmin, isLoading: authLoading } = useRequireAdmin();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const tab = tabFromHash(location.hash);

  // useRequireAdmin sends a signed-in non-admin to /dashboard; say why.
  useEffect(() => {
    if (!authLoading && user && !isAdmin) {
      useToastStore.getState().addToast('error', t('errors.forbidden', { ns: 'common' }));
    }
  }, [authLoading, user, isAdmin, t]);

  // The user list is ordered server-side (it is paginated there). Keeping the
  // previous data while a new order loads stops the whole page flashing back
  // to the skeleton on every sort change.
  const [userSort, setUserSort] = useState<AdminUserSort>('created');
  const { data, isLoading, isError, error, refetch, isRefetching } = useQuery({
    queryKey: ['admin', userSort],
    queryFn: () => getAdminData(userSort),
    placeholderData: keepPreviousData,
  });

  const header = <PageHeader title={t('nav.admin', { ns: 'common' })} />;

  let body: ReactNode;
  if (isError && !data) {
    body = <ErrorState error={error} onRetry={() => void refetch()} retrying={isRefetching} />;
  } else if (authLoading || isLoading || !data) {
    body = <PageSkeleton variant="list" />;
  } else {
    body = (
      <Tabs
        value={tab}
        // The hash is the tab's address: a reload or a shared link opens the same tab.
        onValueChange={(v) => navigate({ hash: `#${v}` }, { replace: true })}
        className="gap-4 lg:gap-6"
      >
        <TabsList className="w-full group-data-[orientation=horizontal]/tabs:h-auto lg:w-fit lg:group-data-[orientation=horizontal]/tabs:h-9">
          <TabsTrigger value="users" className="min-h-11 px-4 lg:min-h-0">{t('adminTabs.users')}</TabsTrigger>
          <TabsTrigger value="invites" className="min-h-11 px-4 lg:min-h-0">{t('adminTabs.invites')}</TabsTrigger>
          <TabsTrigger value="settings" className="min-h-11 px-4 lg:min-h-0">{t('adminTabs.settings')}</TabsTrigger>
        </TabsList>
        <TabsContent value="users">
          <AdminUsers users={data.users} sort={userSort} onSortChange={setUserSort} />
        </TabsContent>
        <TabsContent value="invites">
          <AdminInvites />
        </TabsContent>
        {/* Kept mounted while hidden: settings autosave after a pause, and
            unmounting on a tab switch would cancel a pending save. */}
        <TabsContent value="settings" forceMount className="data-[state=inactive]:hidden">
          <AdminSettings
            settings={data.settings as unknown as Record<string, SettingMeta>}
            settingsOrder={(data as unknown as { settingsOrder?: string[] }).settingsOrder ?? Object.keys(data.settings)}
            onSave={() => queryClient.invalidateQueries({ queryKey: ['admin'] })}
          />
        </TabsContent>
      </Tabs>
    );
  }

  return (
    <div className="flex w-full flex-col">
      {header}
      <div className="pt-4 lg:pt-0">{body}</div>
    </div>
  );
}
