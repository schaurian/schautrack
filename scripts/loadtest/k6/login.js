// Scenario "login": a burst of password logins, each a full argon2id
// verification (64 MiB, the seeded hash uses the app's own parameters).
// A fresh cookie jar per iteration: GET /api/csrf starts a session, the
// login spends it.
import http from 'k6/http';
import { check } from 'k6';
import { RATE, DURATION, arrival, baseFor, pickUser, PASSWORD, thresholds, summaryTrendStats } from './lib.js';

export const options = {
  scenarios: { login: arrival(RATE, DURATION, 1000) },
  thresholds: thresholds(['csrf', 'login']),
  summaryTrendStats,
};

export default function () {
  const n = pickUser();
  const base = baseFor(n);
  const jar = new http.CookieJar();
  const c = http.get(`${base}/api/csrf`, { jar, tags: { name: 'csrf' } });
  let token = '';
  try { token = c.json('token') || c.json('csrfToken'); } catch (_) { /* counted below */ }
  const res = http.post(`${base}/api/auth/login`,
    JSON.stringify({ email: `load-${n}@example.org`, password: PASSWORD, captcha: 'x' }),
    { jar, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token }, tags: { name: 'login' } });
  check(res, { 'login 200': (r) => r.status === 200 });
}
