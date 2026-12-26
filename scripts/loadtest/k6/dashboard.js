// Scenario "dashboard": a user opens the dashboard and, one time in three,
// logs an entry. One iteration is the request set the SPA issues on a
// dashboard load (client/src/api: me, dashboard, day entries, todos, note).
import http from 'k6/http';
import { check } from 'k6';
import { RATE, DURATION, arrival, baseFor, pickUser, sessionHeaders, writeHeaders, today, thresholds, summaryTrendStats } from './lib.js';

export const options = {
  scenarios: { dashboard: arrival(RATE, DURATION, 2000) },
  thresholds: thresholds(['me', 'dashboard', 'entries-day', 'todos-day', 'notes-day', 'entry-create']),
  summaryTrendStats,
};

export default function () {
  const n = pickUser();
  const base = baseFor(n);
  const h = { headers: sessionHeaders(n) };
  const d = today();

  const me = http.get(`${base}/api/me`, Object.assign({ tags: { name: 'me' } }, h));
  check(me, { 'me 200': (r) => r.status === 200 });
  let id = 0;
  try { id = me.json('user.id'); } catch (_) { /* counted by the check */ }

  const rs = http.batch([
    ['GET', `${base}/api/dashboard?range=14`, null, Object.assign({ tags: { name: 'dashboard' } }, h)],
    ['GET', `${base}/entries/day?date=${d}&user=${id}`, null, Object.assign({ tags: { name: 'entries-day' } }, h)],
    ['GET', `${base}/api/todos/day?date=${d}`, null, Object.assign({ tags: { name: 'todos-day' } }, h)],
    ['GET', `${base}/api/notes/day?date=${d}`, null, Object.assign({ tags: { name: 'notes-day' } }, h)],
  ]);
  rs.forEach((r) => check(r, { 'read 200': (x) => x.status === 200 }));

  if (Math.random() < 1 / 3) {
    const w = http.post(`${base}/entries`, JSON.stringify({ amount: '350', entry_name: 'k6 meal' }),
      { headers: writeHeaders(n), tags: { name: 'entry-create' } });
    check(w, { 'write 200': (r) => r.status === 200 });
  }
}
