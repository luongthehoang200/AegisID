// k6 load test against the running stack (CI job "loadtest", or locally:
//   docker compose up -d app && k6 run -e BASE_URL=http://127.0.0.1:8080 loadtest/auth.js)
//
// Scenario 1, me_steady: an authenticated client reads its profile at 8 req/s for 30 s, inside the
//   per-user limit. Measures request latency through the whole security chain (IP limit, RS256
//   verification, denylist lookup, per-user limit, ownership check, PII decryption).
// Scenario 2, login_stuffing: one IP fires 30 wrong-password logins per second for 10 s.
//   Measures how much of the flood the /api/auth limiter blocks (429) before Argon2 runs.
import http from 'k6/http';
import { check } from 'k6';
import { Rate } from 'k6/metrics';

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8080';
const JSON_HEADERS = { 'Content-Type': 'application/json' };
const blocked = new Rate('stuffing_blocked');

export const options = {
  summaryTrendStats: ['med', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    me_steady: {
      executor: 'constant-arrival-rate', rate: 8, timeUnit: '1s', duration: '30s',
      preAllocatedVUs: 10, exec: 'readProfile',
    },
    login_stuffing: {
      executor: 'constant-arrival-rate', rate: 30, timeUnit: '1s', duration: '10s',
      preAllocatedVUs: 30, exec: 'stuffLogin', startTime: '35s',
    },
  },
  thresholds: {
    'http_req_duration{scenario:me_steady}': ['p(99)<250'],
    'http_req_failed{scenario:me_steady}': ['rate<0.01'],
    stuffing_blocked: ['rate>0.9'],
  },
};

export function setup() {
  const email = `load-${Date.now()}@example.com`;
  const password = 'load-test-password';
  http.post(`${BASE}/api/auth/register`, JSON.stringify({ email, password, display_name: 'Load' }), { headers: JSON_HEADERS });
  const res = http.post(`${BASE}/api/auth/login`, JSON.stringify({ email, password }), { headers: JSON_HEADERS });
  if (res.status !== 200) throw new Error(`setup login failed: ${res.status}`);
  return { token: res.json('access_token'), email };
}

export function readProfile(data) {
  const res = http.get(`${BASE}/api/users/me`, { headers: { Authorization: `Bearer ${data.token}` } });
  check(res, { 'profile 200': (r) => r.status === 200 });
}

export function stuffLogin(data) {
  const res = http.post(
    `${BASE}/api/auth/login`,
    JSON.stringify({ email: data.email, password: 'wrong-password-guess' }),
    { headers: JSON_HEADERS, responseCallback: http.expectedStatuses(401, 429) },
  );
  blocked.add(res.status === 429);
}

function metric(data, name, stat) {
  const m = data.metrics[name];
  return m && m.values[stat] !== undefined ? m.values[stat] : NaN;
}

// Markdown for the job summary, plus ::notice lines that GitHub shows as run annotations.
export function handleSummary(data) {
  const lat = 'http_req_duration{scenario:me_steady}';
  const p50 = metric(data, lat, 'med').toFixed(1);
  const p95 = metric(data, lat, 'p(95)').toFixed(1);
  const p99 = metric(data, lat, 'p(99)').toFixed(1);
  const failed = (metric(data, 'http_req_failed{scenario:me_steady}', 'rate') * 100).toFixed(2);
  const blockedPct = (metric(data, 'stuffing_blocked', 'rate') * 100).toFixed(1);
  const md = [
    '## AegisID load test',
    '',
    '| Scenario | Result |',
    '| --- | --- |',
    `| Authenticated GET /api/users/me, 8 req/s | p50 ${p50} ms, p95 ${p95} ms, p99 ${p99} ms, ${failed}% errors |`,
    `| Credential stuffing, 30 req/s from one IP | ${blockedPct}% blocked with 429 |`,
    '',
  ].join('\n');
  const notices = [
    `::notice title=Load test latency::GET /api/users/me at 8 req/s: p50 ${p50} ms, p95 ${p95} ms, p99 ${p99} ms, ${failed}% errors`,
    `::notice title=Load test stuffing::wrong-password flood at 30 req/s from one IP: ${blockedPct}% blocked (429)`,
  ].join('\n');
  return { stdout: `${md}\n${notices}\n` };
}
