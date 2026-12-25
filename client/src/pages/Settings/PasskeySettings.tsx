import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { KeyRound, Pencil } from 'lucide-react';
import { listPasskeys, deletePasskey, renamePasskey, passkeyRegisterBegin, passkeyRegisterFinish, type Passkey } from '@/api/passkeys';
import { formatDate } from '@/lib/format';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import { LoadingButton } from '@/components/app/LoadingButton';
import { useToastStore } from '@/stores/toastStore';
import { useAuthStore } from '@/stores/authStore';
import { passkeyErrorMessage } from '@/lib/passkeyErrors';

interface Props {
  onUpdate: () => void;
}

/** Passkey list, rename and add. Rendered only when the server has passkeys enabled. */
export default function PasskeySettings({ onUpdate }: Props) {
  const { t } = useTranslation('settings');
  const [passkeys, setPasskeys] = useState<Passkey[] | null>(null);
  const [newName, setNewName] = useState('');
  const [registering, setRegistering] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [editName, setEditName] = useState('');
  const addToast = useToastStore((s) => s.addToast);
  const fetchUser = useAuthStore((s) => s.fetchUser);

  const refresh = useCallback(async () => {
    try {
      const data = await listPasskeys();
      setPasskeys(data.passkeys || []);
    } catch {
      setPasskeys((prev) => prev ?? []);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const handleRegister = async () => {
    const name = newName.trim() || t('passkey.defaultName');
    setRegistering(true);
    try {
      const options = await passkeyRegisterBegin();
      const { startRegistration } = await import('@simplewebauthn/browser');
      const credential = await startRegistration({ optionsJSON: options });
      await passkeyRegisterFinish(credential, name);
      addToast('success', t('passkey.registered'));
      setNewName('');
      refresh();
      fetchUser();
      onUpdate();
    } catch (err) {
      addToast('error', passkeyErrorMessage(err, 'register', t, t('passkey.registerFailed')));
    }
    setRegistering(false);
  };

  const handleDelete = async (id: number) => {
    try {
      await deletePasskey(id);
      setPasskeys((prev) => (prev ?? []).filter((p) => p.id !== id));
      addToast('success', t('passkey.removed'));
      onUpdate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('passkey.removeFailed'));
    }
  };

  const handleRename = async (id: number) => {
    const name = editName.trim();
    if (!name) return;
    try {
      await renamePasskey(id, name);
      setEditingId(null);
      refresh();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('passkey.renameFailed'));
    }
  };

  if (!passkeys) {
    return (
      <div className="flex flex-col gap-3" aria-busy="true">
        <Skeleton className="h-11 w-full" />
        <Skeleton className="h-11 w-full" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {passkeys.length === 0 ? (
        <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-6 text-center">
          <KeyRound className="size-6 text-muted-foreground" aria-hidden="true" />
          <p className="text-sm text-muted-foreground">{t('passkey.empty')}</p>
        </div>
      ) : (
        <ul className="flex flex-col divide-y rounded-lg border">
          {passkeys.map((pk) => (
            <li key={pk.id}>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2 font-medium">
                {editingId === pk.id ? (
                  <InlineEditInput
                    className="-ml-[9px] min-h-11 min-w-0 flex-1 rounded-md px-2 lg:min-h-9"
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleRename(pk.id)}
                    onBlur={() => handleRename(pk.id)}
                    autoFocus
                    maxLength={50}
                  />
                ) : (
                  <button
                    type="button"
                    className="group -ml-[9px] flex min-h-11 min-w-0 flex-1 items-center gap-2 rounded-md border border-transparent px-2 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:min-h-9"
                    onClick={() => { setEditingId(pk.id); setEditName(pk.name); }}
                    title={t('passkey.renameTitle')}
                  >
                    <span className="truncate">{pk.name}</span>
                    <Pencil aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground opacity-60 group-hover:opacity-100" />
                  </button>
                )}
                <span className="text-xs font-normal whitespace-nowrap text-muted-foreground">
                  {pk.lastUsedAt ? t('passkey.usedOn', { date: formatDate(pk.lastUsedAt) }) : t('passkey.neverUsed')}
                </span>
                <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive dark:text-foreground dark:hover:text-foreground" onClick={() => handleDelete(pk.id)}>
                  {t('passkey.remove')}
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}

      {passkeys.length > 0 && (
        <p className="text-sm text-muted-foreground">{t('passkey.countUsed', { count: passkeys.length })}</p>
      )}

      {passkeys.length < 10 && (
        <>
          <Separator />
          <div className="flex flex-col gap-2">
            <Label htmlFor="passkey-name" className="sr-only">{t('passkey.namePlaceholder')}</Label>
            <Input
              id="passkey-name"
              placeholder={t('passkey.namePlaceholder')}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              maxLength={50}
              data-autofocus
            />
            <LoadingButton loading={registering} disabled={!newName.trim()} onClick={handleRegister} className="w-full">
              {t('passkey.add')}
            </LoadingButton>
          </div>
        </>
      )}
    </div>
  );
}
