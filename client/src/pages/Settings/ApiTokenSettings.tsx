import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import {
  listApiTokens,
  createApiToken,
  revokeApiToken,
  type ApiToken,
  type ScopeInfo,
} from '@/api/apiTokens';
import { Check, Copy, KeyRound } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Skeleton } from '@/components/ui/skeleton';
import { LoadingButton } from '@/components/app/LoadingButton';
import { ErrorState } from '@/components/app/ErrorState';
import { formatDate } from '@/lib/format';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { isAtTokenLimit, isTokenExpired } from '@/lib/apiTokenLimits';
import { useToastStore } from '@/stores/toastStore';
import { scopeSummary } from '@/lib/scopes';
import { useDialogCloseGuard } from '@/components/app/dialogCloseGuard';

/**
 * Personal access tokens for the public API (/api/v1).
 *
 * Lives on /account with the other credentials, not on /settings: a token is a
 * way to authenticate as this account, not a tracking preference.
 *
 * The created secret is held in component state and shown once. It is
 * deliberately NOT persisted anywhere — not localStorage, not the query cache —
 * because the whole security property of hashing it server-side is that no
 * second copy exists.
 */
export default function ApiTokenSettings() {
  const { t } = useTranslation('settings');
  const addToast = useToastStore((s) => s.addToast);

  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [scopes, setScopes] = useState<ScopeInfo[]>([]);
  const [max, setMax] = useState(20);
  const [loaded, setLoaded] = useState(false);
  // A failed load is not "no tokens": an empty list there told the user they
  // had none (and invited a duplicate) when the request had simply failed.
  const [loadError, setLoadError] = useState<unknown>(null);
  const [retrying, setRetrying] = useState(false);

  const [creating, setCreating] = useState(false);
  const [formOpen, setFormOpen] = useState(false);
  const [name, setName] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [expiry, setExpiry] = useState<string>('90');

  // The one-time secret. Cleared when the user dismisses it.
  const [freshToken, setFreshToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // The secret is not shown again: closing the dialog over it asks first.
  useDialogCloseGuard(
    freshToken
      ? { title: t('apiTokens.closeGuardTitle'), description: t('apiTokens.closeGuardDescription'), confirm: t('apiTokens.closeGuardConfirm') }
      : null,
  );

  const refresh = useCallback(async () => {
    try {
      const data = await listApiTokens();
      setTokens(data.tokens || []);
      setScopes(data.scopes || []);
      setMax(data.max || 20);
      setLoadError(null);
    } catch (err) {
      setLoadError(err);
    } finally {
      setLoaded(true);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const toggleScope = (scope: string) => {
    setSelected((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const resetForm = () => {
    setFormOpen(false);
    setName('');
    setSelected([]);
    setExpiry('90');
  };

  const handleCreate = async () => {
    if (!name.trim() || selected.length === 0) return;
    setCreating(true);
    try {
      const days = expiry === 'never' ? undefined : Number(expiry);
      const res = await createApiToken(name.trim(), selected, days);
      setFreshToken(res.token);
      setCopied(false);
      resetForm();
      refresh();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('apiTokens.createFailed'));
    }
    setCreating(false);
  };

  const handleRevoke = async (token: ApiToken) => {
    try {
      await revokeApiToken(token.id);
      setTokens((prev) => prev.filter((x) => x.id !== token.id));
      addToast('success', t('apiTokens.revoked', { name: token.name }));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('apiTokens.revokeFailed'));
    }
  };

  const handleCopy = async () => {
    if (!freshToken) return;
    try {
      await navigator.clipboard.writeText(freshToken);
      setCopied(true);
    } catch {
      // Clipboard access can be denied; the value is selectable on screen, so
      // this is a convenience failing, not the flow failing.
      addToast('error', t('apiTokens.copyFailed'));
    }
  };

  if (!loaded) {
    return (
      <div className="flex flex-col gap-3" aria-busy="true">
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-14 w-full" />
        <Skeleton className="h-11 w-full" />
      </div>
    );
  }

  // Never over the one-time secret: it is shown once and must stay readable.
  if (loadError && !freshToken) {
    return (
      <ErrorState
        error={loadError}
        retrying={retrying}
        onRetry={async () => {
          setRetrying(true);
          await refresh();
          setRetrying(false);
        }}
      />
    );
  }

  // Only live tokens count, exactly as the server's cap does. Gating on
  // tokens.length instead hid the "New token" button from anyone whose expired
  // tokens padded the list to `max`, for tokens the server would have minted.
  const atLimit = isAtTokenLimit(tokens, max);

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        {t('apiTokens.intro')}{' '}
        {/* Server-rendered API reference, not an app route. */}
        <a href="/api/v1/docs" target="_blank" rel="noreferrer" className="font-medium text-foreground underline underline-offset-4">
          {t('apiTokens.specLink')}
        </a>
      </p>

      {/* One-time secret display. */}
      {freshToken && (
        <div className="flex flex-col gap-3 rounded-lg border border-foreground p-3">
          <p className="text-sm font-medium">{t('apiTokens.copyNow')}</p>
          {/* Distinguishable from the `stk_abc123…` prefix chips in the list
              below, which would otherwise be ambiguous to select. */}
          <code data-testid="api-token-secret" className="block w-full rounded-md bg-muted px-3 py-2 font-mono text-sm break-all select-all">
            {freshToken}
          </code>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Button variant="outline" onClick={handleCopy}>
              {copied ? <Check /> : <Copy />}
              {copied ? t('apiTokens.copied') : t('apiTokens.copy')}
            </Button>
            <Button onClick={() => setFreshToken(null)}>{t('apiTokens.dismiss')}</Button>
          </div>
        </div>
      )}

      {tokens.length === 0 && !formOpen && (
        <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-6 text-center">
          <KeyRound className="size-6 text-muted-foreground" aria-hidden="true" />
          <p className="text-sm text-muted-foreground">{t('apiTokens.empty')}</p>
        </div>
      )}

      {tokens.length > 0 && (
        <ul className="flex flex-col divide-y rounded-lg border">
          {tokens.map((tok) => {
            // An expired token authenticates nothing, so it has to read as
            // dead: muted name, an "expired" badge, and the date in the
            // destructive colour rather than the neutral grey a live token uses.
            const expired = isTokenExpired(tok);
            return (
              <li key={tok.id} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className={`flex items-center gap-2 truncate font-medium ${expired ? 'text-muted-foreground' : ''}`}>
                    <span className="truncate">{tok.name}</span>
                    {expired && <Badge variant="outline" className="border-destructive text-destructive dark:text-foreground">{t('apiTokens.expiredBadge')}</Badge>}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    <code className="font-mono">{tok.prefix}…</code>
                    {' · '}
                    <span title={tok.scopes.join(' ')}>{scopeSummary(tok.scopes, t)}</span>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {tok.last_used_at ? t('apiTokens.usedOn', { date: formatDate(tok.last_used_at) }) : t('apiTokens.neverUsed')}
                    {tok.expires_at && ' · '}
                    {tok.expires_at &&
                      (expired ? (
                        <span className="text-destructive dark:text-foreground">{t('apiTokens.expiredOn', { date: formatDate(tok.expires_at) })}</span>
                      ) : (
                        t('apiTokens.expires', { date: formatDate(tok.expires_at) })
                      ))}
                  </div>
                </div>
                <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive dark:text-foreground dark:hover:text-foreground" onClick={() => handleRevoke(tok)}>
                  {t('apiTokens.revoke')}
                </Button>
              </li>
            );
          })}
        </ul>
      )}

      {!formOpen && !atLimit && (
        <Button onClick={() => setFormOpen(true)} className="w-full">{t('apiTokens.newToken')}</Button>
      )}

      {atLimit && !formOpen && <p className="text-sm text-muted-foreground">{t('apiTokens.atLimit', { max })}</p>}

      {formOpen && (
        <div className="flex flex-col gap-4 rounded-lg border p-3">
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-name" className="sr-only">{t('apiTokens.namePlaceholder')}</Label>
            <Input
              id="api-token-name"
              placeholder={t('apiTokens.namePlaceholder')}
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={60}
              autoFocus
            />
          </div>

          <fieldset className="flex flex-col gap-2">
            <legend className="mb-2 text-sm font-medium">{t('apiTokens.scopesLabel')}</legend>
            <ScrollArea className="h-64 rounded-md border">
              <div className="flex flex-col p-1">
                {scopes.map((s) => (
                  <label key={s.scope} className="flex min-h-11 cursor-pointer items-start gap-3 rounded-md px-2 py-2 hover:bg-accent/50">
                    <Checkbox className="mt-0.5" checked={selected.includes(s.scope)} onCheckedChange={() => toggleScope(s.scope)} />
                    <span className="text-sm">
                      <code className="font-mono text-xs">{s.scope}</code>
                      <span className="block text-xs text-muted-foreground">{s.description}</span>
                    </span>
                  </label>
                ))}
              </div>
            </ScrollArea>
          </fieldset>

          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-expiry">{t('apiTokens.expiryLabel')}</Label>
            <Select value={expiry} onValueChange={setExpiry}>
              <SelectTrigger id="api-token-expiry" data-testid="api-token-expiry" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="30">{t('apiTokens.expiry30')}</SelectItem>
                <SelectItem value="90">{t('apiTokens.expiry90')}</SelectItem>
                <SelectItem value="365">{t('apiTokens.expiry365')}</SelectItem>
                <SelectItem value="never">{t('apiTokens.expiryNever')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <Button variant="ghost" onClick={resetForm}>{t('apiTokens.cancel')}</Button>
            <LoadingButton loading={creating} disabled={!name.trim() || selected.length === 0} onClick={handleCreate}>
              {t('apiTokens.create')}
            </LoadingButton>
          </div>
        </div>
      )}
    </div>
  );
}
