import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Pencil } from 'lucide-react';
import type { LinkRequest, AcceptedLink, LinkShares } from '@/types';
import { requestLink, respondToLink, removeLink, updateLinkLabel, setLinkShares } from '@/api/links';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { LoadingButton } from '@/components/app/LoadingButton';
import { useToastStore } from '@/stores/toastStore';
import { SettingsCard } from './SettingsSection';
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
  incomingRequests: LinkRequest[];
  outgoingRequests: LinkRequest[];
  acceptedLinks: AcceptedLink[];
  availableSlots: number;
  onUpdate: () => void;
}

function GroupTitle({ children, count }: { children: React.ReactNode; count?: number }) {
  return (
    <h4 className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
      {children}
      {count !== undefined && count > 0 && <Badge variant="secondary" className="tabular-nums">{count}</Badge>}
    </h4>
  );
}

export default function LinkSettings({ incomingRequests, outgoingRequests, acceptedLinks, availableSlots, onUpdate }: Props) {
  const { t } = useTranslation('settings');
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const addToast = useToastStore((s) => s.addToast);

  const handleRequest = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      await requestLink(email);
      setEmail('');
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('link.requestFailed'));
    }
    setLoading(false);
  };

  const handleRespond = async (linkId: number, action: 'accept' | 'decline') => {
    try {
      await respondToLink(linkId, action);
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('link.respondFailed'));
    }
  };

  const handleRemove = async (linkId: number) => {
    try {
      await removeLink(linkId);
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('link.removeFailed'));
    }
  };

  const blocks: React.ReactNode[] = [];

  if (incomingRequests.length > 0) {
    blocks.push(
      <div key="in" className="flex flex-col gap-2">
        <GroupTitle count={incomingRequests.length}>{t('link.incoming')}</GroupTitle>
        {incomingRequests.map((req) => (
          <div key={req.id} className="flex flex-wrap items-center gap-2">
            <span className="min-w-0 flex-1 truncate">{req.email}</span>
            <Button size="sm" onClick={() => handleRespond(req.id, 'accept')}>{t('link.accept')}</Button>
            <Button size="sm" variant="ghost" onClick={() => handleRespond(req.id, 'decline')}>{t('link.decline')}</Button>
          </div>
        ))}
      </div>,
    );
  }

  if (outgoingRequests.length > 0) {
    blocks.push(
      <div key="out" className="flex flex-col gap-2">
        <GroupTitle>{t('link.pending')}</GroupTitle>
        {outgoingRequests.map((req) => (
          <div key={req.id} className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate">{req.email}</span>
            <Button size="sm" variant="ghost" onClick={() => handleRemove(req.id)}>{t('link.cancel')}</Button>
          </div>
        ))}
      </div>,
    );
  }

  if (acceptedLinks.length > 0) {
    blocks.push(
      <div key="linked" className="flex flex-col gap-2">
        <GroupTitle>{t('link.linked')}</GroupTitle>
        <div className="flex flex-col divide-y">
          {acceptedLinks.map((link) => (
            <LinkRow key={link.linkId} link={link} onRemove={() => handleRemove(link.linkId)} onUpdate={onUpdate} />
          ))}
        </div>
      </div>,
    );
  }

  if (availableSlots > 0) {
    blocks.push(
      <form key="form" onSubmit={handleRequest} className="flex flex-col gap-2">
        <Label htmlFor="link-email">{t('link.requestLabel')}</Label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input id="link-email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} required className="sm:flex-1" />
          <LoadingButton type="submit" loading={loading}>{t('link.sendRequest')}</LoadingButton>
        </div>
      </form>,
    );
  }

  return (
    <SettingsCard title={t('link.heading')}>
      {blocks.map((b, i) => (
        <div key={i} className="flex flex-col gap-4">
          {i > 0 && <Separator />}
          {b}
        </div>
      ))}
    </SettingsCard>
  );
}

function LinkRow({ link, onRemove, onUpdate }: { link: AcceptedLink; onRemove: () => void; onUpdate: () => void }) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const [editing, setEditing] = useState(false);
  const [label, setLabel] = useState(link.label || '');
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [shares, setShares] = useState<LinkShares>(link.shares);
  const addToast = useToastStore((s) => s.addToast);

  // Seed the editor from the current label each time it opens. Seeding it once
  // at mount let a tab that missed a rename made elsewhere write its old label
  // back over the newer one.
  const startEditing = () => {
    setLabel(link.label || '');
    setEditing(true);
  };

  const saveLabel = async () => {
    if (label === (link.label || '')) {
      setEditing(false);
      return;
    }
    try {
      await updateLinkLabel(link.linkId, label);
      // Refresh the settings query so the edited label doesn't visually
      // revert to the stale server copy on the next render.
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('link.labelUpdateFailed'));
    }
    setEditing(false);
  };

  const toggleShare = async (cat: keyof LinkShares) => {
    const next = { ...shares, [cat]: !shares[cat] };
    setShares(next); // optimistic
    try {
      const res = await setLinkShares(link.linkId, next);
      setShares(res.shares);
    } catch (err) {
      setShares(shares); // revert
      addToast('error', err instanceof Error ? err.message : t('link.share.updateFailed'));
    }
  };

  const CATS: { key: keyof LinkShares; label: string }[] = [
    { key: 'nutrition', label: t('link.share.nutrition') },
    { key: 'weight', label: t('link.share.weight') },
    { key: 'todos', label: t('link.share.todos') },
    { key: 'notes', label: t('link.share.notes') },
    { key: 'savedfoods', label: t('link.share.savedfoods') },
  ];

  return (
    <div data-testid="link-row" className="flex flex-col gap-3 py-3 first:pt-0 last:pb-0">
      {/* font-medium sits on the row so the input inherits it; display and input share
          -ml-[9px] + 1px border + px-2, so the text stays flush and never moves. */}
      <div className="flex items-center gap-2 font-medium">
        {editing ? (
          <InlineEditInput
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            onBlur={saveLabel}
            onKeyDown={(e) => e.key === 'Enter' && saveLabel()}
            autoFocus
            className="-ml-[9px] min-h-11 flex-1 rounded-md px-2 lg:min-h-9"
          />
        ) : (
          <button
            type="button"
            onClick={startEditing}
            className="group -ml-[9px] flex min-h-11 min-w-0 flex-1 items-center gap-2 rounded-md border border-transparent px-2 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:min-h-9"
          >
            <span className="truncate">{link.label || link.email}</span>
            <Pencil aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground opacity-60 group-hover:opacity-100" />
          </button>
        )}
        <Button size="sm" variant="outline" className="bg-transparent text-destructive hover:text-destructive dark:border-destructive dark:bg-transparent dark:text-foreground dark:hover:text-foreground" onClick={() => setConfirmRemove(true)}>{t('link.remove')}</Button>
      </div>
      {/* Removing a link cannot be undone: linking again takes a new request
          and the other person's acceptance. */}
      <AlertDialog open={confirmRemove} onOpenChange={setConfirmRemove}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('link.confirmRemove.title', { name: link.label || link.email })}</AlertDialogTitle>
            <AlertDialogDescription>{t('link.confirmRemove.body')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{tc('ui.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={onRemove}>{t('link.confirmRemove.confirm')}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {/* A form so Radix renders its hidden native inputs alongside each
          checkbox button: linked-sse.spec reads the share state from them. */}
      <form onSubmit={(e) => e.preventDefault()} className="flex flex-col gap-2">
        <p className="text-sm text-muted-foreground">{t('link.share.readOnlyNote')}</p>
        <div className="flex flex-wrap gap-2">
          {CATS.map(({ key, label: catLabel }) => (
            // The testid is what e2e drives. Addressing these by their visible
            // text instead couples the suite to the copy: renaming this label
            // once already broke link-sharing.spec.ts, and the label is
            // translated into eight locales besides.
            <Label
              key={key}
              data-testid={`share-toggle-${key}`}
              className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md border px-3 font-normal has-[[data-state=checked]]:border-foreground lg:min-h-9"
            >
              <Checkbox name={`share-${key}`} checked={shares[key]} onCheckedChange={() => toggleShare(key)} />
              {catLabel}
            </Label>
          ))}
        </div>
        {/* Shares start off on both sides, so an accepted link showed nothing
            on either dashboard and nothing said why. */}
        <p className="text-sm text-muted-foreground">{t('link.share.hint')}</p>
      </form>
    </div>
  );
}
