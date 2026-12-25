// Shared helpers for the k6 scenarios. Seeded users are numbered 1..USERS
// (loadtool seed): session cookie loadtest-sid-<n>, CSRF token loadtest-csrf,
// API token stk_loadtest<n zero-padded to 35>, password loadtest-password-123.

export const TARGETS = (__ENV.TARGETS || 'http://127.0.0.1:3191').split(',');
export const USERS = parseInt(__ENV.USERS || '2000', 10);
export const RATE = parseFloat(__ENV.RATE || '50');
export const DURATION = __ENV.DURATION || '60s';
export const PASSWORD = 'loadtest-password-123';

// User n always goes to the same replica, so the two-replica runs split users
// (and their DB rows) evenly between them.
export function baseFor(n) {
  return TARGETS[n % TARGETS.length];
}

export function pickUser() {
  return Math.floor(Math.random() * USERS) + 1;
}

export function sessionHeaders(n, extra) {
  return Object.assign(
    { Cookie: `schautrack.sid=loadtest-sid-${n}`, Accept: 'application/json' },
    extra || {},
  );
}

export function writeHeaders(n) {
  return sessionHeaders(n, { 'X-CSRF-Token': 'loadtest-csrf', 'Content-Type': 'application/json' });
}

export function tokenFor(n) {
  return 'stk_loadtest' + String(n).padStart(35, '0');
}

export function today() {
  return new Date().toISOString().slice(0, 10);
}

// A constant arrival rate: RATE iterations per second for DURATION, however
// slow the server gets (a closed loop would hide a slowdown by slowing down
// the clients with it).
export function arrival(rate, duration, maxVUs) {
  return {
    executor: 'constant-arrival-rate',
    rate: Math.round(rate),
    timeUnit: '1s',
    duration,
    preAllocatedVUs: Math.min(maxVUs, Math.max(10, Math.round(rate))),
    maxVUs,
  };
}

// Recorded, not enforced: run.sh reads the summary. They make k6 print the
// percentiles the capacity table needs, overall and per request name.
export function thresholds(names) {
  const t = {
    http_req_failed: ['rate<1'],
    http_req_duration: ['p(50)>=0', 'p(95)>=0', 'p(99)>=0'],
  };
  for (const n of names) t[`http_req_duration{name:${n}}`] = ['p(50)>=0', 'p(95)>=0', 'p(99)>=0'];
  return t;
}

export const summaryTrendStats = ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'];
