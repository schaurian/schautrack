// The bare i18next singleton, not '@/i18n': it is the same instance (src/i18n
// initialises it), but importing the module would pull the English catalogs
// out of the entry chunk into a shared one (tests/i18nBundleSplit.test.ts).
import i18n from 'i18next';
import { useStepUpStore } from '@/stores/stepUpStore';
import { localizeServerError } from './serverErrors';

let csrfToken: string | null = null;
let on401Callback: (() => void) | null = null;

export function setOn401(callback: () => void) {
  on401Callback = callback;
}

// The account this tab believes it is signed in as, and what to do when the
// browser's session turns out to belong to someone else. Wired in App.tsx; the
// client cannot import the auth store directly (the store imports the client).
let sessionUserId: () => number | null = () => null;
let onSessionChangedCallback: () => void = () => window.location.reload();

export function setSessionGuard(guard: { currentUserId: () => number | null; onSessionChanged?: () => void }) {
  sessionUserId = guard.currentUserId;
  if (guard.onSessionChanged) onSessionChangedCallback = guard.onSessionChanged;
}

// A 401 from these is a wrong password or code the user just typed, not a dead
// session: the dialog stays open with an inline error. A body with lockout:true
// means the server did end the session, and that still goes to on401.
const CREDENTIAL_CHECK_ENDPOINTS = ['/api/auth/step-up', '/2fa/enable'];

function errorMessage(err: { error?: string } | null | undefined, fallbackKey: string): string {
  if (err?.error) return localizeServerError(err.error);
  return i18n.t(fallbackKey, { ns: 'common' });
}

/**
 * Who does the browser's session cookie belong to right now? A CSRF 403 in a
 * tab that has been open a while usually means the session was replaced: signed
 * out and back in, perhaps as another account, in a different tab. A blind retry
 * with a freshly fetched token would then write this tab's (account A's) form
 * into account B. So before retrying, check the session's user against the one
 * this tab was rendered for.
 */
async function sessionStillOurs(expected: number): Promise<'same' | 'changed' | 'signedOut' | 'unknown'> {
  let res: Response;
  try {
    res = await fetch('/api/me', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' });
  } catch {
    return 'unknown';
  }
  if (res.status === 401) return 'signedOut';
  if (!res.ok) return 'unknown';
  const body = await res.json().catch(() => null) as { user?: { id?: number } } | null;
  const id = body?.user?.id;
  if (typeof id !== 'number') return 'unknown';
  return id === expected ? 'same' : 'changed';
}

async function fetchCsrfToken(): Promise<string> {
  const res = await fetch('/api/csrf');
  if (!res.ok) throw new Error('Failed to fetch CSRF token');
  const data = await res.json() as { token: string };
  csrfToken = data.token;
  return data.token;
}

export async function getCsrfToken(): Promise<string> {
  if (csrfToken) return csrfToken;
  return fetchCsrfToken();
}

export function api<T = unknown>(
  url: string,
  options: RequestInit = {}
): Promise<T> {
  return request<T>(url, options, false);
}

async function request<T>(url: string, options: RequestInit, csrfRetried: boolean): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set('Accept', 'application/json');

  if (options.method && options.method !== 'GET') {
    const token = await getCsrfToken();
    headers.set('X-CSRF-Token', token);
    if (options.body && typeof options.body === 'string' && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
  }

  const res = await fetch(url, { ...options, headers, credentials: 'same-origin', cache: 'no-store' });

  // 403 means either CSRF failure, step-up required, or a plain
  // authorization failure. Inspect the body to decide. clone() so we can
  // still consume the body in the CSRF retry path.
  if (res.status === 403) {
    const body = await res.clone().json().catch(() => null) as
      | { requireStepUp?: boolean; methods?: string[]; totpRequired?: boolean; error?: string }
      | null;

    if (body?.requireStepUp) {
      // Suspend this request until the user completes step-up. The modal
      // calls retry() on success, which re-runs the original api() call;
      // its result resolves the promise we return here. So callers see a
      // normal async response (or a rejection if the user cancels).
      return new Promise<T>((resolve, reject) => {
        useStepUpStore.getState().enqueue({
          methods: body.methods ?? [],
          totpRequired: !!body.totpRequired,
          retry: async () => {
            try {
              resolve(await api<T>(url, options));
            } catch (err) {
              // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- propagates the retried api() call's own rejection, which is always an ApiError/Error already
              reject(err);
            }
          },
          cancel: () => reject(new ApiError(403, 'Step-up cancelled', {})),
        });
      });
    }

    // Only mutating requests carry a CSRF token, so only they can hit a
    // stale-token 403. A 403 on GET/HEAD is a real authorization failure, and
    // so is a second 403 after one refresh.
    const method = (options.method || 'GET').toUpperCase();
    if (method === 'GET' || method === 'HEAD' || csrfRetried) {
      throw new ApiError(403, errorMessage(body, 'errors.forbidden'), (body ?? {}));
    }

    // CSRF failure. Never replay into a session that is not this tab's.
    csrfToken = null;
    const expected = sessionUserId();
    if (expected !== null) {
      const owner = await sessionStillOurs(expected);
      if (owner === 'signedOut') {
        if (on401Callback) on401Callback();
        throw new ApiError(401, i18n.t('errors.unauthorized', { ns: 'common' }), {});
      }
      if (owner === 'changed') {
        onSessionChangedCallback();
        throw new ApiError(409, i18n.t('errors.sessionChanged', { ns: 'common' }), { sessionChanged: true });
      }
      if (owner === 'unknown') {
        throw new ApiError(403, errorMessage(body, 'errors.forbidden'), (body ?? {}));
      }
    }
    // Same account (or a signed-out page such as login): refresh the token
    // and go through the whole response handling once more, so a 401 or a
    // step-up demand on the retry is treated like any other.
    await fetchCsrfToken();
    return request<T>(url, options, true);
  }

  if (res.status === 401) {
    // 401 from a step-up endpoint usually means the password / TOTP / passkey
    // the user just entered didn't validate — the modal stays open and shows
    // an inline error. EXCEPTION: if the body has lockout:true, the server
    // destroyed the session after too many failed attempts; in that case we
    // do want the on401 redirect path (clear user, kick to /login).
    const isCredentialCheck = CREDENTIAL_CHECK_ENDPOINTS.some((p) => url === p || url.startsWith(`${p}/`) || url.startsWith(`${p}?`));
    const err = await res.json().catch(() => ({})) as
      { error?: string; lockout?: boolean };
    const sessionKilled = !isCredentialCheck || err.lockout === true;
    if (sessionKilled) {
      csrfToken = null;
      if (on401Callback) on401Callback();
    }
    throw new ApiError(401, errorMessage(err, 'errors.unauthorized'), err);
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({})) as { error?: string };
    throw new ApiError(res.status, errorMessage(err, 'errors.requestFailed'), err);
  }

  return parseBody<T>(res);
}

// Tolerant body handling: empty / non-JSON responses resolve to {} instead
// of throwing a SyntaxError from res.json().
function parseBody<T>(res: Response): Promise<T> {
  const contentType = res.headers.get('content-type');
  if (!contentType?.includes('application/json')) {
    return Promise.resolve({} as T);
  }
  return res.json();
}

export class ApiError extends Error {
  status: number;
  data: Record<string, unknown>;

  constructor(status: number, message: string, data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.data = data;
  }
}
