import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Plus, Trash2 } from 'lucide-react';
import { createInvite, getInvites, deleteInvite } from '@/api/admin';
import { useToastStore } from '@/stores/toastStore';
import { formatDate } from '@/lib/format';
import { cn } from '@/lib/utils';
import { ErrorState } from '@/components/app/ErrorState';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import type { InviteCode } from '@/types';

export default function AdminInvites() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch, isRefetching } = useQuery({ queryKey: ['invites'], queryFn: getInvites });
  const [email, setEmail] = useState('');
  const [creating, setCreating] = useState(false);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  const handleCreate = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      await createInvite({ email: email || undefined });
      setEmail('');
      queryClient.invalidateQueries({ queryKey: ['invites'] });
    } catch (err) {
      useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('admin.createInviteFailed'));
    }
    setCreating(false);
  };

  const handleDelete = async (id: number) => {
    try {
      await deleteInvite(id);
      queryClient.invalidateQueries({ queryKey: ['invites'] });
    } catch (err) {
      useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('admin.deleteInviteFailed'));
    }
  };

  const handleCopy = async (invite: InviteCode) => {
    const link = `${window.location.origin}/register?invite=${invite.code}`;
    try {
      await navigator.clipboard.writeText(link);
      setCopiedId(invite.id);
      setTimeout(() => setCopiedId(null), 2000);
    } catch { /* ignore */ }
  };

  const invites = data?.invites || [];

  return (
    <Card data-testid="invite-manager" className="gap-4 py-4 lg:py-6">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('admin.inviteCodesHeading')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 px-4 lg:px-6">
        <form onSubmit={handleCreate} className="flex flex-col gap-2 sm:flex-row">
          <Input
            inputMode="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder={t('admin.emailOptionalPlaceholder')}
            aria-label={t('admin.emailOptionalPlaceholder')}
            // sm:flex-1, not flex-1: in the stacked (column) layout a 0 basis
            // collapsed the input to 32px.
            className="sm:flex-1"
          />
          <LoadingButton type="submit" loading={creating}>
            {!creating && <Plus aria-hidden="true" />}
            {t('admin.createInvite')}
          </LoadingButton>
        </form>

        {isError && !data ? (
          <ErrorState error={error} onRetry={() => void refetch()} retrying={isRefetching} />
        ) : isLoading ? (
          <div className="flex flex-col gap-2" role="status" aria-busy="true">
            <span className="sr-only">{t('ui.loading', { ns: 'common' })}</span>
            {[0, 1, 2].map((i) => <Skeleton key={i} className="h-14 w-full rounded-lg" />)}
          </div>
        ) : invites.length > 0 && (
          <ul className="flex flex-col divide-y overflow-hidden rounded-lg border">
            {invites.map((invite) => {
              const expired = !!invite.expires_at && new Date(invite.expires_at) < new Date();
              return (
                <li key={invite.id} data-testid="invite-row" className="flex flex-col gap-2 px-3 py-3 sm:flex-row sm:items-center sm:gap-3">
                  <div className="flex min-w-0 flex-1 flex-col gap-1">
                    <code className="font-mono text-sm break-all">{invite.code}</code>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                      {invite.email && (
                        <span className={cn(invite.unredeemable ? 'text-destructive line-through' : 'text-muted-foreground')}>
                          {invite.email}
                        </span>
                      )}
                      {/* A dead code looked identical to a good one in this
                          list, which is how it stayed invisible. Struck
                          through and labelled, so it is obvious which row to
                          delete and reissue. */}
                      {invite.unredeemable && !invite.used_by && (
                        <span data-status="danger" className="text-destructive">{t('admin.inviteUnredeemable')}</span>
                      )}
                      {invite.expires_at && !invite.used_by && (
                        <Badge
                          variant="outline"
                          data-status={expired ? 'danger' : 'none'}
                          className={cn(expired ? 'border-destructive text-destructive' : 'text-muted-foreground')}
                        >
                          {t('admin.expiresOn', { date: formatDate(invite.expires_at) })}
                        </Badge>
                      )}
                      {invite.used_by && (
                        <Badge variant="secondary">{t('admin.usedBy', { email: invite.used_by_email })}</Badge>
                      )}
                    </div>
                  </div>
                  {!invite.used_by && (
                    <div className="flex shrink-0 items-center gap-1 self-end sm:self-auto">
                      <Button type="button" variant="ghost" size="sm" onClick={() => handleCopy(invite)}>
                        {copiedId === invite.id ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
                        {copiedId === invite.id ? t('admin.copied') : t('admin.copyLink')}
                      </Button>
                      <Button type="button" variant="ghost" size="sm" onClick={() => handleDelete(invite.id)}>
                        <Trash2 aria-hidden="true" />
                        {t('admin.delete')}
                      </Button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
