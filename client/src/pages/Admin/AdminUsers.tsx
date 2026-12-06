import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { MoreHorizontal, Search, Trash2, UserX } from 'lucide-react';
import { deleteUser } from '@/api/admin';
import { useToastStore } from '@/stores/toastStore';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { formatDate, formatRelativeTime } from '@/lib/format';
import { EmptyState } from '@/components/app/EmptyState';
import { LoadingButton } from '@/components/app/LoadingButton';
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import type { AdminUser, AdminUserSort } from '@/types';

const INITIAL_USERS = 25;
const LOAD_MORE_BATCH = 25;

/**
 * "Last login 3 days ago", exact time on hover. A NULL is not "never": the
 * column only started recording on the deploy that introduced it, so an older
 * account may well have signed in before then; say exactly that instead.
 */
function LastLogin({ value, withLabel = true }: { value: string | null; withLabel?: boolean }) {
  const { t } = useTranslation('settings');
  // The label stays in the DOM on desktop too (sr-only there, the column
  // header says it), so the cell reads the same to everyone.
  const label = <span className={withLabel ? undefined : 'sr-only'}>{t('admin.lastLoginLabel')} </span>;
  if (!value) {
    const why = t('admin.lastLoginUnknownTitle');
    return (
      <span data-testid="admin-user-last-login" className="whitespace-nowrap" title={why}>
        {label}{'—'}
        <span className="sr-only"> ({why})</span>
      </span>
    );
  }
  const absolute = formatDate(value, undefined, { dateStyle: 'medium', timeStyle: 'short' });
  return (
    <span data-testid="admin-user-last-login" className="whitespace-nowrap">
      {label}
      <time dateTime={value} title={absolute}>{formatRelativeTime(value)}</time>
    </span>
  );
}

function RowMenu({ user, onDelete }: { user: AdminUser; onDelete: (u: AdminUser) => void }) {
  const { t } = useTranslation('settings');
  return (
    // Non-modal: the menu hands over to an AlertDialog, and a modal menu
    // closing underneath a dialog that is opening fights it for focus.
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={t('ui.moreActions', { ns: 'common' })} data-testid="admin-user-menu">
          <MoreHorizontal aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem variant="destructive" className="min-h-11 lg:min-h-8" onSelect={() => onDelete(user)}>
          <Trash2 aria-hidden="true" />
          {t('admin.delete')}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export default function AdminUsers({
  users,
  sort,
  onSortChange,
}: {
  users: AdminUser[];
  sort: AdminUserSort;
  onSortChange: (sort: AdminUserSort) => void;
}) {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const isDesktop = useMediaQuery('(min-width: 768px)');
  const [search, setSearch] = useState('');
  const [shown, setShown] = useState(INITIAL_USERS);
  const sentinelRef = useRef<HTMLDivElement>(null);

  // The user awaiting confirmation. Kept after close so the dialog's text does
  // not blank out during its exit animation; `confirmOpen` drives visibility.
  const [target, setTarget] = useState<AdminUser | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const filtered = search
    ? users.filter((u) => u.email.toLowerCase().includes(search.toLowerCase()))
    : users;
  const visible = filtered.slice(0, shown);
  const hasMore = shown < filtered.length;

  // Infinite scroll: when the bottom sentinel comes into view, reveal another
  // batch. Re-runs when filtered grows/shrinks or shown changes.
  useEffect(() => {
    if (!hasMore) return;
    const node = sentinelRef.current;
    if (!node) return;
    const obs = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setShown((n) => n + LOAD_MORE_BATCH);
        }
      },
      { rootMargin: '120px' },
    );
    obs.observe(node);
    return () => obs.disconnect();
  }, [hasMore, filtered.length]);

  const askDelete = (u: AdminUser) => {
    setTarget(u);
    setConfirmOpen(true);
  };

  // The only path that deletes: the dialog's confirm button. Cancel, Escape
  // and an outside click all go through onOpenChange(false), which only closes.
  const confirmDelete = async () => {
    if (!target) return;
    setDeleting(true);
    try {
      await deleteUser(target.id);
      queryClient.invalidateQueries({ queryKey: ['admin'] });
      setConfirmOpen(false);
    } catch (err) {
      useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('admin.deleteUserFailed'));
    }
    setDeleting(false);
  };

  const verifiedText = (u: AdminUser) => (u.email_verified ? t('admin.verified') : t('admin.unverified'));

  return (
    <section className="flex flex-col gap-4" aria-labelledby="admin-users-heading">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h2 id="admin-users-heading" className="text-base font-semibold">{t('admin.usersHeading', { count: filtered.length })}</h2>
        <ToggleGroup
          type="single"
          variant="outline"
          aria-label={t('admin.sortLabel')}
          value={sort}
          // A single ToggleGroup can be toggled off; the list always has an order.
          onValueChange={(v) => {
            if (!v) return;
            onSortChange(v as AdminUserSort);
            setShown(INITIAL_USERS);
          }}
          className="w-full sm:w-fit"
        >
          <ToggleGroupItem value="created" className="h-11 flex-1 data-[state=on]:bg-primary data-[state=on]:text-primary-foreground lg:h-9">{t('admin.sortNewest')}</ToggleGroupItem>
          <ToggleGroupItem value="last_login_desc" className="h-11 flex-1 data-[state=on]:bg-primary data-[state=on]:text-primary-foreground lg:h-9">{t('admin.sortRecentLogin')}</ToggleGroupItem>
          <ToggleGroupItem value="last_login_asc" className="h-11 flex-1 data-[state=on]:bg-primary data-[state=on]:text-primary-foreground lg:h-9">{t('admin.sortOldestLogin')}</ToggleGroupItem>
        </ToggleGroup>
      </div>

      <div className="relative">
        <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <Input
          type="search"
          value={search}
          onChange={(e) => { setSearch(e.target.value); setShown(INITIAL_USERS); }}
          placeholder={t('admin.searchPlaceholder')}
          aria-label={t('admin.searchPlaceholder')}
          className="pl-9"
        />
      </div>

      {visible.length === 0 ? (
        <div className="rounded-xl border">
          <EmptyState icon={UserX} title={t('admin.noUsersFound')} />
        </div>
      ) : isDesktop ? (
        <div className="rounded-xl border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">{t('login.emailLabel', { ns: 'auth' })}</TableHead>
                <TableHead>{t('admin.lastLoginLabel')}</TableHead>
                <TableHead className="w-12 pr-2"><span className="sr-only">{t('ui.moreActions', { ns: 'common' })}</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((u) => (
                <TableRow key={u.id} data-testid="admin-user-row">
                  <TableCell className="max-w-0 pl-4">
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <span className="truncate font-medium">{u.email}</span>
                      <span data-testid="admin-user-created" className="text-muted-foreground">
                        {verifiedText(u)}{' \u00B7 '}{formatDate(u.created_at)}
                      </span>
                    </div>
                  </TableCell>
                  <TableCell className="w-40 text-muted-foreground">
                    <LastLogin value={u.last_login_at} withLabel={false} />
                  </TableCell>
                  <TableCell className="pr-2 text-right">
                    <RowMenu user={u} onDelete={askDelete} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ) : (
        <ul className="flex flex-col gap-2">
          {visible.map((u) => (
            <li key={u.id} data-testid="admin-user-row" className="flex items-start gap-2 rounded-xl border bg-card py-3 pr-1 pl-4">
              <div className="flex min-w-0 flex-1 flex-col gap-1 py-1">
                <span className="truncate font-medium">{u.email}</span>
                <span data-testid="admin-user-created" className="text-sm text-muted-foreground">
                  {verifiedText(u)}{' · '}{formatDate(u.created_at)}
                </span>
                <span className="text-sm text-muted-foreground"><LastLogin value={u.last_login_at} /></span>
              </div>
              <RowMenu user={u} onDelete={askDelete} />
            </li>
          ))}
        </ul>
      )}

      {hasMore && (
        <div ref={sentinelRef} className="py-3 text-center text-sm text-muted-foreground">
          {t('admin.loadingMore')}
        </div>
      )}

      <AlertDialog
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!open && !deleting) setConfirmOpen(false);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="break-all">{t('confirmDeleteUser.title', { email: target?.email ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('confirmDeleteUser.body')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t('ui.cancel', { ns: 'common' })}</AlertDialogCancel>
            {/* A plain button, not AlertDialogAction: Action closes on click,
                before the request has had a chance to fail. */}
            <LoadingButton variant="destructive" loading={deleting} onClick={() => void confirmDelete()}>
              {t('confirmDeleteUser.confirm')}
            </LoadingButton>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
