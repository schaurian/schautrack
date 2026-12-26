import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { bcryptHash } from './bcrypt';
import { DB_CONTAINER, WEB_CONTAINER } from './containers';

const DB_USER = process.env.POSTGRES_USER || 'schautrack';
const DB_NAME = process.env.POSTGRES_DB || 'schautrack';
const MAILPIT_URL = process.env.MAILPIT_URL || 'http://localhost:8025';

/**
 * Run a SQL query against the test database and return the first line of trimmed output.
 *
 * Pass `vars` to bind values as psql variables instead of interpolating them into the SQL
 * string. Reference them in `sql` as `:'name'` (safely quoted string literal) or `:name`
 * (raw). This keeps user-controlled values (emails, hashes) out of the SQL text, so a value
 * containing a quote can neither break nor inject into the statement.
 *
 * The command is invoked via execFileSync with an argument array (no shell), so the container
 * name and variable values are never re-parsed by a shell.
 */
/**
 * The admin email the app under test recognises, read from its web
 * container's ADMIN_EMAIL (see ./containers for which container that is).
 */
export function detectAdminEmail(): string {
  try {
    const email = execFileSync('docker', ['exec', WEB_CONTAINER, 'printenv', 'ADMIN_EMAIL'], { encoding: 'utf-8' }).trim();
    if (email) return email;
  } catch { /* fall through to the compose.test.yml default */ }
  return 'admin@test.com';
}

export function psql(sql: string, vars: Record<string, string | number> = {}): string {
  const varArgs = Object.entries(vars).flatMap(([k, v]) => ['-v', `${k}=${v}`]);
  const raw = execFileSync(
    'docker',
    ['exec', '-i', DB_CONTAINER, 'psql', '-U', DB_USER, '-d', DB_NAME, '-tA', ...varArgs],
    { input: sql + '\n', encoding: 'utf-8' }
  ).trim();
  // Filter out command tags like "INSERT 0 1", "DELETE 3", "UPDATE 1" etc.
  const lines = raw.split('\n').filter(l => !/^(INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\s/.test(l));
  return lines.join('\n').trim();
}

// Re-exported so the specs that already import bcryptHash from this module keep working.
// The implementation lives in ./bcrypt so setup-test-user.ts can use it without pulling in
// this module's container-detection side effects. See that file for why it is bcrypt at all.
export { bcryptHash };

/** Generate a valid TOTP code from a base32 secret.
 *
 *  The server accepts each code once: it records the 30-second step of the
 *  last code it took and refuses any step that is not newer
 *  (service.ConsumeTOTP). So successive calls never return a step already
 *  handed out. The server allows one step of skew, so the next step is used
 *  when the current one is spent (or about to end); only when that one is
 *  spent too does this wait for the clock. The last step is kept in a temp
 *  file per secret, so a retried test in a fresh worker does not reuse it.
 *
 *  That wait is real time with the worker blocked: a spec that needs more
 *  codes than the clock hands out spends up to 31 s per extra code. A serial
 *  spec that logs in with TOTP test after test calls resetTOTPReplayGuard
 *  between tests instead of queueing on the clock. */
export function generateTOTP(secret: string): string {
  const stateFile = totpStateFile(secret);
  let last = -1;
  try { last = parseInt(fs.readFileSync(stateFile, 'utf8'), 10); } catch { /* first use */ }
  if (!Number.isFinite(last)) last = -1;

  let counter: number;
  for (;;) {
    const epoch = Math.floor(Date.now() / 1000);
    const current = Math.floor(epoch / 30);
    // Near the end of a window, prefer the next step so the code does not
    // expire on its way to the server.
    counter = Math.max(epoch % 30 >= 25 ? current + 1 : current, last + 1);
    if (counter <= current + 1) break;
    execFileSync('sleep', [String(30 - (epoch % 30) + 1)]);
  }
  fs.writeFileSync(stateFile, String(counter));

  return totpForStep(secret, counter);
}

function totpStateFile(secret: string): string {
  return path.join(os.tmpdir(), `schautrack-e2e-totp-${crypto.createHash('sha256').update(secret).digest('hex').slice(0, 16)}`);
}

/**
 * Forget the TOTP step the server last accepted for this user, and the step
 * generateTOTP last handed out for this secret, so the next code comes from
 * the current 30-second step again.
 *
 * Each code is single-use (service.ConsumeTOTP), and the server takes only
 * the current step and one either side. two-factor.spec.ts used seven codes
 * in about a minute, so by its fifth test generateTOTP was steps ahead of the
 * clock and slept twice, about 30 s each, inside that test's 60 s budget
 * ("5. Disable 2FA": Test timeout of 60000ms exceeded). The refusal of a
 * spent code is the server's to prove (handler/totp_replay_test.go); these
 * specs test enabling, using and disabling 2FA, not the clock.
 */
export function resetTOTPReplayGuard(userId: string | number, secret: string): void {
  psql(`UPDATE users SET totp_last_step = NULL WHERE id = :uid`, { uid: userId });
  fs.rmSync(totpStateFile(secret), { force: true });
}

/** The TOTP code of one 30-second step; spends nothing. */
export function totpForStep(secret: string, counter: number): string {
  // Decode base32 secret
  const base32chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of secret.toUpperCase().replace(/=+$/, '')) {
    const val = base32chars.indexOf(c);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const key = Buffer.alloc(Math.floor(bits.length / 8));
  for (let i = 0; i < key.length; i++) {
    key[i] = parseInt(bits.substring(i * 8, i * 8 + 8), 2);
  }

  // TOTP: HMAC-SHA1 of time counter
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter & 0xffffffff, 4);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24 | hmac[offset + 1] << 16 | hmac[offset + 2] << 8 | hmac[offset + 3]) % 1000000;
  return code.toString().padStart(6, '0');
}

/** Fetch all messages from MailPit, optionally filtered by recipient. */
export async function fetchMailpitMessages(to?: string): Promise<MailpitMessage[]> {
  const query = to ? `?query=to:${encodeURIComponent(to)}` : '';
  const res = await fetch(`${MAILPIT_URL}/api/v1/search${query}`);
  if (!res.ok) throw new Error(`MailPit API error: ${res.status}`);
  const data = await res.json();
  return data.messages || [];
}

/** One MailPit message in full (subject and both bodies). */
export async function fetchMailpitMessage(id: string): Promise<{ Subject: string; Text: string; HTML: string }> {
  const res = await fetch(`${MAILPIT_URL}/api/v1/message/${id}`);
  if (!res.ok) throw new Error(`MailPit message fetch error: ${res.status}`);
  return res.json();
}

/** Extract a 6-digit code from the latest email to a given address. */
export async function extractCodeFromEmail(to: string, retries = 10): Promise<string> {
  for (let i = 0; i < retries; i++) {
    const messages = await fetchMailpitMessages(to);
    if (messages.length > 0) {
      const msg = messages[0];
      // Fetch full message to get body
      const res = await fetch(`${MAILPIT_URL}/api/v1/message/${msg.ID}`);
      if (!res.ok) throw new Error(`MailPit message fetch error: ${res.status}`);
      const full = await res.json();
      const body = full.Text || full.HTML || '';
      const match = body.match(/(\d{6})/);
      if (match) return match[1];
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`No email with 6-digit code found for ${to} after ${retries} retries`);
}

/** Clear all MailPit messages. */
export async function clearMailpit(): Promise<void> {
  await fetch(`${MAILPIT_URL}/api/v1/messages`, { method: 'DELETE' });
}

const DEFAULT_PASSWORD = 'test1234test';

/**
 * Playwright runs `beforeAll` once per *worker process*, and `fullyParallel`
 * spreads the tests of a single file across every worker. A spec that seeds its
 * account in `beforeAll` therefore re-enters this function — destructive
 * cleanup and all — while its own sibling tests are already mid-flight in the
 * other workers, deleting the entries/todos/notes they just created.
 *
 * That is not a UI race, but it is indistinguishable from one at the assertion:
 * the entry is gone, so `POST /entries/:id/update` 404s ("Entry not found"),
 * `/entries/day` no longer lists it, and an SSE peer never sees the completion
 * or note it is waiting for. It hit entry-edit, sse-realtime, macro-colors and
 * the two shell specs alike.
 *
 * Partitioning the account by TEST_PARALLEL_INDEX fixes it at the source:
 * Playwright keeps at most one live worker per parallel index, so each worker
 * owns a private row and its cleanup can only ever touch data it created
 * itself. Nothing is serialised, so the suite keeps its parallelism.
 *
 * The suffix is omitted outside a worker (setup scripts, ad-hoc `tsx` runs) so
 * those keep addressing the unsuffixed account.
 */
const WORKER_SUFFIX = process.env.TEST_PARALLEL_INDEX ? `-w${process.env.TEST_PARALLEL_INDEX}` : '';

/**
 * Create or reset an isolated test user for a specific spec file.
 * Returns { email, password, id }. Call in beforeAll() for test isolation.
 * The user gets all features enabled (macros, todos, notes) and clean data.
 *
 * The account is per worker, not per spec file — see WORKER_SUFFIX above.
 */
export function createIsolatedUser(specName: string, opts: { features?: boolean } = {}): { email: string; password: string; id: string } {
  const email = `e2e-${specName}${WORKER_SUFFIX}@test.local`;
  const password = DEFAULT_PASSWORD;
  const hash = bcryptHash(password);
  const features = opts.features !== false;

  // Upsert user atomically to avoid race conditions when multiple workers call this simultaneously.
  // email/hash are bound as psql variables (:'email' / :'hash') so they are safely quoted.
  const id = psql(
    `INSERT INTO users (email, password_hash, email_verified)
     VALUES (:'email', :'hash', true)
     ON CONFLICT (email) DO UPDATE SET password_hash = :'hash', email_verified = true, totp_enabled = false, totp_secret = NULL
     RETURNING id`,
    { email, hash }
  );
  // Clean all data. One round-trip: every `psql()` is its own `docker exec`,
  // and this ran seven of them on every call, in every worker, for every spec.
  psql(`DELETE FROM totp_backup_codes WHERE user_id = ${id};
    DELETE FROM calorie_entries WHERE user_id = ${id};
    DELETE FROM weight_entries WHERE user_id = ${id};
    DELETE FROM todo_completions WHERE todo_id IN (SELECT id FROM todos WHERE user_id = ${id});
    DELETE FROM todos WHERE user_id = ${id};
    DELETE FROM daily_notes WHERE user_id = ${id};
    DELETE FROM ai_usage WHERE user_id = ${id};
    DELETE FROM saved_foods WHERE user_id = ${id};`);

  if (features) {
    psql(`UPDATE users SET
      macros_enabled = '{"calories": true, "protein": true, "carbs": true, "fat": true, "fiber": true, "sugar": true, "auto_calc_calories": false}',
      macro_goals = '{"calories": 2000, "protein": 150, "carbs": 250, "fat": 65, "fiber": 25, "sugar": 50, "calories_mode": "limit", "protein_mode": "target", "carbs_mode": "limit", "fat_mode": "limit"}',
      todos_enabled = true,
      notes_enabled = true,
      daily_goal = 2000
      WHERE id = ${id}`);
  }

  return { email, password, id };
}

/**
 * Deterministically expire a user's step-up grace window so the very next
 * sensitive action re-prompts immediately.
 *
 * This is the reliable, instant replacement for `page.waitForTimeout(12000)`
 * (sleeping past the test-env STEP_UP_TTL). Step-up freshness is stored purely
 * server-side as a `step_up_at` unix timestamp inside the session JSON (see
 * internal/session/store.go: MarkStepUp / HasRecentStepUp), which is reloaded
 * from the DB on every request. Back-dating it to the epoch makes
 * HasRecentStepUp() return false on the next request — no wall-clock waiting,
 * no flakiness. Every active session row for the user is updated, which is
 * harmless for stale/prior-login rows.
 *
 * Pass the numeric user id (e.g. from createIsolatedUser().id).
 */
export function expireStepUpGrace(userId: string | number): void {
  psql(
    `UPDATE "session"
     SET sess = jsonb_set(sess::jsonb, '{step_up_at}', to_jsonb(0), true)::json
     WHERE sess->>'userId' = '${userId}'`
  );
}

/**
 * Deterministically refresh a user's step-up grace (set `step_up_at` to now)
 * so an assertion that must run *inside* the grace window can't flake when UI
 * latency would otherwise push the action past STEP_UP_TTL. The inverse of
 * expireStepUpGrace(). Pass the numeric user id.
 */
export function refreshStepUpGrace(userId: string | number): void {
  psql(
    `UPDATE "session"
     SET sess = jsonb_set(sess::jsonb, '{step_up_at}', to_jsonb(extract(epoch from now())::bigint), true)::json
     WHERE sess->>'userId' = '${userId}'`
  );
}

/**
 * Login as a specific user via the API (fast, no UI interaction).
 * Uses direct HTTP requests to get a session cookie, then creates a browser context with it.
 */
export async function loginUser(browser: import('@playwright/test').Browser, email: string, password: string, contextOptions: import('@playwright/test').BrowserContextOptions = {}): Promise<{ context: import('@playwright/test').BrowserContext; page: import('@playwright/test').Page }> {
  const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';

  // Get CSRF token and session cookie via API
  const csrfRes = await fetch(`${baseURL}/api/csrf`);
  const setCookie = csrfRes.headers.get('set-cookie') || '';
  const sidMatch = setCookie.match(/schautrack\.sid=([^;]+)/);
  const sid = sidMatch ? sidMatch[1] : '';
  const { token } = await csrfRes.json() as { token: string };

  // Login via API
  const loginRes = await fetch(`${baseURL}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': token,
      'Cookie': `schautrack.sid=${sid}`,
    },
    body: JSON.stringify({ email, password }),
  });

  if (!loginRes.ok) {
    const body = await loginRes.text();
    throw new Error(`API login failed (${loginRes.status}): ${body}`);
  }

  // Extract the session cookie from the login response
  const loginSetCookie = loginRes.headers.get('set-cookie') || '';
  const loginSidMatch = loginSetCookie.match(/schautrack\.sid=([^;]+)/);
  const loginSid = loginSidMatch ? loginSidMatch[1] : sid;

  // Create browser context with the session cookie
  const context = await browser.newContext({
    ...contextOptions,
    baseURL,
    storageState: {
      cookies: [{
        name: 'schautrack.sid',
        value: loginSid,
        domain: new URL(baseURL).hostname,
        path: '/',
        httpOnly: true,
        secure: false,
        sameSite: 'Lax',
        expires: -1,
      }],
      origins: [],
    },
  });
  const page = await context.newPage();
  return { context, page };
}

/**
 * Open the add-food sheet and return its dialog locator. The entry form lives
 * behind the FAB at every viewport width — there is no inline form on desktop —
 * so any test that fills the form has to open the sheet first. Tracking an entry
 * closes the sheet, so call this again before each subsequent entry.
 */
export async function openAddFood(page: import('@playwright/test').Page) {
  const fab = page.getByRole('button', { name: 'Add food' });
  await fab.waitFor({ state: 'visible', timeout: 15000 });
  await fab.click();
  const dialog = page.getByRole('dialog', { name: 'Add food' });
  await dialog.waitFor({ state: 'visible', timeout: 10000 });
  return dialog;
}

interface MailpitMessage {
  ID: string;
  From: { Address: string };
  To: { Address: string }[];
  Subject: string;
  Snippet: string;
}
