import { useState, useEffect, useRef, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useRequireAdmin } from '@/hooks/useAuth';
import { getAdminData, saveAdminSettings, deleteUser, createInvite, getInvites, deleteInvite } from '@/api/admin';
import { Button } from '@/components/legacy/Button';
import { useToastStore } from '@/stores/toastStore';
import { useAutosave } from '@/hooks/useAutosave';
import { Input } from '@/components/legacy/Input';
import { Card } from '@/components/legacy/Card';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { SegmentedControl } from '@/components/legacy/SegmentedControl';
import { formatDate, formatRelativeTime } from '@/lib/format';
import type { AdminUser, AdminUserSort, InviteCode } from '@/types';

/** Sentinel for "no value" — Radix Select disallows an item with value="". */
const UNSET = '__unset__';

export default function Admin() {
  const { t } = useTranslation('settings');
  const { isLoading: authLoading } = useRequireAdmin();
  const queryClient = useQueryClient();
  // The user list is ordered server-side (it is paginated there). Keeping the
  // previous data while a new order loads stops the whole page flashing back
  // to the spinner on every sort change.
  const [userSort, setUserSort] = useState<AdminUserSort>('created');
  const { data, isLoading } = useQuery({
    queryKey: ['admin', userSort],
    queryFn: () => getAdminData(userSort),
    placeholderData: keepPreviousData,
  });

  if (authLoading || isLoading || !data) {
    return <div className="flex items-center justify-center p-12"><div className="size-6 rounded-full border-2 border-primary border-t-transparent animate-spin" /></div>;
  }

  const handleDeleteUser = async (userId: number) => {
    if (!confirm(t('admin.deleteUserConfirm'))) return;
    try {
      await deleteUser(userId);
      queryClient.invalidateQueries({ queryKey: ['admin'] });
    } catch (err) {
      useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('admin.deleteUserFailed'));
    }
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Visually hidden: the nav names the page, but the document needs an h1. */}
      <h1 className="sr-only">{t('nav.admin', { ns: 'common' })}</h1>
      <AdminSettingsForm
        settings={data.settings as unknown as Record<string, SettingMeta>}
        settingsOrder={(data as unknown as { settingsOrder?: string[] }).settingsOrder ?? Object.keys(data.settings)}
        onSave={() => queryClient.invalidateQueries({ queryKey: ['admin'] })}
      />

      <InviteManager />

      <UserList users={data.users} sort={userSort} onSortChange={setUserSort} onDelete={handleDeleteUser} />
    </div>
  );
}

const INITIAL_USERS = 25;
const LOAD_MORE_BATCH = 25;

function UserList({
  users,
  sort,
  onSortChange,
  onDelete,
}: {
  users: AdminUser[];
  sort: AdminUserSort;
  onSortChange: (sort: AdminUserSort) => void;
  onDelete: (id: number) => void;
}) {
  const { t } = useTranslation('settings');
  const [search, setSearch] = useState('');
  const [shown, setShown] = useState(INITIAL_USERS);
  const sentinelRef = useRef<HTMLDivElement>(null);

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

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <h3 className="text-base font-semibold">{t('admin.usersHeading', { count: filtered.length })}</h3>
        <SegmentedControl
          name="admin-user-sort"
          aria-label={t('admin.sortLabel')}
          value={sort}
          onChange={(v) => { onSortChange(v as AdminUserSort); setShown(INITIAL_USERS); }}
          options={[
            { value: 'created', label: t('admin.sortNewest') },
            { value: 'last_login_desc', label: t('admin.sortRecentLogin') },
            { value: 'last_login_asc', label: t('admin.sortOldestLogin') },
          ]}
        />
      </div>
      <input
        type="text"
        value={search}
        onChange={(e) => { setSearch(e.target.value); setShown(INITIAL_USERS); }}
        placeholder={t('admin.searchPlaceholder')}
        className="w-full rounded-md border border-input bg-muted/50 px-3 py-2 text-sm text-foreground outline-none transition-colors focus:border-ring focus:ring-1 focus:ring-ring mb-3"
      />
      <div className="flex flex-col">
        {visible.map((user) => (
          <div key={user.id} data-testid="admin-user-row" className="flex items-center gap-3 border-b border-border py-2 text-sm last:border-b-0">
            {/* Email on its own line with the details wrapping underneath, so the
                row still fits at phone width (the Android app is a WebView). */}
            <div className="flex-1 min-w-0">
              <div className="font-semibold overflow-hidden text-ellipsis whitespace-nowrap">{user.email}</div>
              <div className="flex flex-wrap gap-x-1 text-xs text-muted-foreground">
                <span className="whitespace-nowrap">
                  {user.email_verified ? t('admin.verified') : t('admin.unverified')}
                  {' \u00B7 '}
                  {formatDate(user.created_at)}
                </span>
                {/* Below sm the last login always takes its own line, so the
                    separator would only dangle at the end of the first. */}
                <span aria-hidden="true" data-testid="admin-user-last-login-sep" className="hidden sm:inline">{'\u00B7'}</span>
                <span className="basis-full sm:basis-auto"><LastLogin value={user.last_login_at} /></span>
              </div>
            </div>
            <Button size="sm" variant="destructive" onClick={() => onDelete(user.id)}>{t('admin.delete')}</Button>
          </div>
        ))}
        {visible.length === 0 && (
          <div className="py-4 text-center text-sm text-muted-foreground">{t('admin.noUsersFound')}</div>
        )}
      </div>
      {hasMore && (
        <div ref={sentinelRef} className="py-3 text-center text-xs text-muted-foreground">
          {t('admin.loadingMore')}
        </div>
      )}
    </Card>
  );
}

/**
 * "Last login 3 days ago", exact time on hover. A NULL is not "never": the
 * column only started recording on the deploy that introduced it, so an older
 * account may well have signed in before then — say exactly that instead.
 */
function LastLogin({ value }: { value: string | null }) {
  const { t } = useTranslation('settings');
  if (!value) {
    const why = t('admin.lastLoginUnknownTitle');
    return (
      <span data-testid="admin-user-last-login" className="whitespace-nowrap" title={why}>
        {t('admin.lastLoginLabel')} {'\u2014'}
        <span className="sr-only"> ({why})</span>
      </span>
    );
  }
  const absolute = formatDate(value, undefined, { dateStyle: 'medium', timeStyle: 'short' });
  return (
    <span data-testid="admin-user-last-login" className="whitespace-nowrap">
      {t('admin.lastLoginLabel')}{' '}
      <time dateTime={value} title={absolute}>{formatRelativeTime(value)}</time>
    </span>
  );
}

interface SettingMeta {
  value: string;
  source: string;
  section: string;
  tier: 'hot' | 'restart';
  secret: boolean;
  dangerous: boolean;
  help: string;
  isSet: boolean;
  envVar: string;
}

// Order in which sections are rendered; titles/descriptions come from the
// `admin.sections.<key>` i18n catalog.
const SECTION_ORDER = ['general', 'ai', 'oidc', 'passkeys', 'features', 'smtp', 'security', 'legal', 'seo'];

function AdminSettingsForm({
  settings,
  settingsOrder,
  onSave,
}: {
  settings: Record<string, SettingMeta>;
  settingsOrder: string[];
  onSave: () => void;
}) {
  const { t } = useTranslation('settings');
  // values are user-edited drafts; only keys present here are sent on save.
  // Secret fields default to absent (we never receive the stored value); a
  // user typing into one populates the draft.
  const [values, setValues] = useState<Record<string, string>>({});

  // Group settings by section, preserving the canonical order from the server.
  const sections: Record<string, string[]> = {};
  for (const key of settingsOrder) {
    const s = settings[key];
    if (!s) continue;
    (sections[s.section] ??= []).push(key);
  }

  // Autosave like the rest of the app. Dangerous settings still require the
  // typed confirmation before they leave the browser — a declined prompt
  // reverts that field's draft while the rest of the change still saves.
  const saveFn = useCallback(async (draft: Record<string, string>) => {
    // Only send settings that aren't env-controlled.
    const editable = Object.fromEntries(
      Object.entries(draft).filter(([k]) => settings[k]?.source !== 'env'),
    );

    for (const k of Object.keys(editable)) {
      if (!settings[k]?.dangerous) continue;
      const meta = settings[k];
      const phrase = k === 'passkeys_rp_id' ? t('admin.confirmPhraseInvalidatePasskeys')
        : k === 'ai_key_encryption_secret' ? t('admin.confirmPhraseOrphanAiKeys')
        : t('admin.confirmPhraseGeneric');
      const typed = window.prompt(
        t('admin.dangerousPrompt', { envVar: meta.envVar, help: meta.help, phrase }),
      );
      if (typed !== phrase) {
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- removing a declined key from a fresh local copy; keys come from our own settings map, not user input
        delete editable[k];
        setValues((prev) => {
          const next = { ...prev };
          // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- same: copy-minus-key state update on our own keys
          delete next[k];
          return next;
        });
        useToastStore.getState().addToast('info', t('admin.saveCancelled'));
      }
    }
    if (Object.keys(editable).length === 0) return;

    await saveAdminSettings(editable);
    setValues((prev) => {
      const next = { ...prev };
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clearing saved drafts out of a fresh copy; keys are our own setting names
      for (const k of Object.keys(editable)) delete next[k];
      return next;
    });
    onSave();
  }, [settings, onSave, t]);

  useAutosave(values, saveFn);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">{t('admin.appSettingsHeading')}</h2>
      </div>
      {SECTION_ORDER.map((sectionKey) => {
        const keys = sections[sectionKey];
        if (!keys || keys.length === 0) return null;
        const title = t(`admin.sections.${sectionKey}.title`);
        const description = t(`admin.sections.${sectionKey}.description`, { defaultValue: '' }) || undefined;
        return (
          <SettingsSection
            key={sectionKey}
            title={title}
            description={description}
            keys={keys}
            settings={settings}
            values={values}
            setValues={setValues}
          />
        );
      })}
    </div>
  );
}

function SettingsSection({
  title,
  description,
  keys,
  settings,
  values,
  setValues,
}: {
  title: string;
  description?: string;
  keys: string[];
  settings: Record<string, SettingMeta>;
  values: Record<string, string>;
  setValues: (next: Record<string, string>) => void;
}) {
  return (
    <Card>
      <h3 className="text-base font-semibold mb-1">{title}</h3>
      {description && <p className="text-xs text-muted-foreground mb-4">{description}</p>}
      <div className="flex flex-col gap-3">
        {keys.map((key) => (
          <SettingField
            key={key}
            settingKey={key}
            meta={settings[key]}
            draft={values[key]}
            isDirty={key in values}
            onChange={(v) => setValues({ ...values, [key]: v })}
          />
        ))}
      </div>
    </Card>
  );
}

function SettingField({
  settingKey,
  meta,
  draft,
  isDirty,
  onChange,
}: {
  settingKey: string;
  meta: SettingMeta;
  draft: string | undefined;
  isDirty: boolean;
  onChange: (v: string) => void;
}) {
  const { t } = useTranslation('settings');
  const [revealing, setRevealing] = useState(false);
  const isEnv = meta.source === 'env';
  const isBool = ['enable_legal', 'enable_barcode', 'oidc_require_invite', 'smtp_secure', 'trust_proxy', 'robots_index'].includes(settingKey);
  const isRegistrationMode = settingKey === 'enable_registration';
  // isDirty === `key in values`, so a dirty row always has a draft string;
  // `??` encodes that invariant without a non-null assertion.
  const value = draft ?? meta.value;

  // Secrets: don't pre-populate the input. Show a "set" indicator + Replace
  // button. Once revealing, show an empty input the user types into.
  const showSecretMask = meta.secret && !isDirty && !revealing;

  const inputClass = 'w-full rounded-md border border-input bg-muted/50 px-3 py-2 text-sm text-foreground outline-none transition-colors focus:border-ring focus:ring-1 focus:ring-ring disabled:opacity-50 disabled:cursor-not-allowed';

  const fieldId = `admin-setting-${settingKey}`;
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-2 flex-wrap">
        <label htmlFor={fieldId} className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          {meta.envVar}
        </label>
        {isEnv && (
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground border border-border">
            {t('admin.envBadge')}
          </span>
        )}
        {meta.tier === 'restart' && !isEnv && (
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-yellow-500/10 text-yellow-400 border border-yellow-500/30" title={t('admin.restartRequiredTitle')}>
            {t('admin.restartRequiredBadge')}
          </span>
        )}
        {meta.dangerous && !isEnv && (
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-destructive/10 text-destructive border border-destructive/30">
            {t('admin.dangerousBadge')}
          </span>
        )}
        {isDirty && <span className="text-[10px] text-primary">{t('admin.unsavedBadge')}</span>}
      </div>

      {isRegistrationMode ? (
        <Select value={value || UNSET} onValueChange={(v) => onChange(v === UNSET ? '' : v)} disabled={isEnv}>
          <SelectTrigger id={fieldId} data-testid={fieldId}><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value={UNSET}>{t('admin.registrationDefault')}</SelectItem>
            <SelectItem value="open">{t('admin.registrationOpen')}</SelectItem>
            <SelectItem value="invite">{t('admin.registrationInvite')}</SelectItem>
            <SelectItem value="false">{t('admin.registrationDisabled')}</SelectItem>
          </SelectContent>
        </Select>
      ) : isBool ? (
        <Select value={value || UNSET} onValueChange={(v) => onChange(v === UNSET ? '' : v)} disabled={isEnv}>
          <SelectTrigger id={fieldId} data-testid={fieldId}><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value={UNSET}>{t('admin.unset')}</SelectItem>
            <SelectItem value="true">{t('admin.boolTrue')}</SelectItem>
            <SelectItem value="false">{t('admin.boolFalse')}</SelectItem>
          </SelectContent>
        </Select>
      ) : showSecretMask ? (
        <div className="flex items-center gap-2">
          <span className={`flex-1 ${inputClass} ${meta.isSet ? 'text-muted-foreground' : 'text-muted-foreground/50'}`}>
            {meta.isSet ? t('admin.secretStored') : t('admin.unset')}
          </span>
          <Button type="button" size="sm" variant="ghost" onClick={() => setRevealing(true)} disabled={isEnv}>
            {t('admin.replace')}
          </Button>
        </div>
      ) : (
        <input
          id={fieldId}
          type={meta.secret ? 'password' : 'text'}
          className={inputClass}
          value={value || ''}
          onChange={(e) => onChange(e.target.value)}
          disabled={isEnv}
          placeholder={meta.secret ? t('admin.secretPlaceholder') : ''}
          autoComplete={meta.secret ? 'new-password' : 'off'}
        />
      )}

      {meta.help && <p className="text-xs text-muted-foreground/80">{meta.help}</p>}
    </div>
  );
}

function InviteManager() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { data } = useQuery({ queryKey: ['invites'], queryFn: getInvites });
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
    <Card data-testid="invite-manager">
      <h3 className="text-base font-semibold mb-4">{t('admin.inviteCodesHeading')}</h3>
      <form onSubmit={handleCreate} className="flex gap-2 mb-4">
        <Input
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder={t('admin.emailOptionalPlaceholder')}
          className="flex-1"
        />
        <Button type="submit" size="sm" loading={creating}>{t('admin.createInvite')}</Button>
      </form>

      {invites.length > 0 && (
        <div className="flex flex-col divide-y divide-border rounded-md border border-border overflow-hidden">
          {invites.map((invite) => (
            <div key={invite.id} data-testid="invite-row" className="flex items-center gap-3 px-3 py-2 text-sm">
              <div className="flex-1 min-w-0">
                <code className="text-xs font-mono text-foreground break-all">{invite.code}</code>
                {invite.email && (
                  <span className={`text-xs ml-2 ${invite.unredeemable ? 'text-destructive line-through' : 'text-muted-foreground'}`}>
                    {invite.email}
                  </span>
                )}
                {/* A dead code looked identical to a good one in this list, which is
                    how it stayed invisible: the recipient just kept being told the
                    address was wrong. Struck through and labelled so it is obvious
                    at a glance which row to delete and reissue. */}
                {invite.unredeemable && !invite.used_by && (
                  <span className="text-xs text-destructive ml-2">{t('admin.inviteUnredeemable')}</span>
                )}
                {invite.expires_at && !invite.used_by && (
                  <span className={`text-xs ml-2 ${new Date(invite.expires_at) < new Date() ? 'text-destructive' : 'text-muted-foreground/60'}`}>
                    {t('admin.expiresOn', { date: formatDate(invite.expires_at) })}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {invite.used_by ? (
                  <span className="text-xs text-muted-foreground">{t('admin.usedBy', { email: invite.used_by_email })}</span>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => handleCopy(invite)}
                      className="text-xs text-primary hover:underline"
                    >
                      {copiedId === invite.id ? t('admin.copied') : t('admin.copyLink')}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(invite.id)}
                      className="text-xs text-muted-foreground hover:text-destructive transition-colors"
                    >
                      {t('admin.delete')}
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
