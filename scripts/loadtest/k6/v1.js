// Scenario "v1": API-token clients, a read-heavy mix with some writes.
import http from 'k6/http';
import { check } from 'k6';
import { RATE, DURATION, arrival, baseFor, pickUser, tokenFor, today, thresholds, summaryTrendStats } from './lib.js';

export const options = {
  scenarios: { v1: arrival(RATE, DURATION, 2000) },
  thresholds: thresholds(['v1-entries', 'v1-days', 'v1-me', 'v1-weight', 'v1-entry-create']),
  summaryTrendStats,
};

export default function () {
  const n = pickUser();
  const base = `${baseFor(n)}/api/v1`;
  const h = { Authorization: `Bearer ${tokenFor(n)}`, Accept: 'application/json' };
  const r = Math.random();
  let res;
  if (r < 0.35) {
    res = http.get(`${base}/entries?date=${today()}`, { headers: h, tags: { name: 'v1-entries' } });
  } else if (r < 0.55) {
    res = http.get(`${base}/days?from=${daysAgo(13)}&to=${today()}`, { headers: h, tags: { name: 'v1-days' } });
  } else if (r < 0.70) {
    res = http.get(`${base}/me`, { headers: h, tags: { name: 'v1-me' } });
  } else if (r < 0.80) {
    res = http.get(`${base}/weight`, { headers: h, tags: { name: 'v1-weight' } });
  } else {
    h['Content-Type'] = 'application/json';
    h['Idempotency-Key'] = `k6-${__VU}-${__ITER}-${Date.now()}`;
    res = http.post(`${base}/entries`, JSON.stringify({ calories: 300, name: 'k6 v1' }),
      { headers: h, tags: { name: 'v1-entry-create' } });
  }
  check(res, { '2xx': (x) => x.status >= 200 && x.status < 300 });
}

function daysAgo(k) {
  return new Date(Date.now() - k * 86400000).toISOString().slice(0, 10);
}
