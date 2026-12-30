import http from 'k6/http';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';

// Fail explicitly if any required setting is missing (HR-A2: zero default fallbacks).
function requireEnv(name) {
  const val = __ENV[name];
  if (val === undefined || val === '') {
    throw new Error(`Missing required k6 env var: ${name}`);
  }
  return val;
}

const BASE_URL = requireEnv('BASE_URL').replace(/\/$/, '');
const APP_ORIGIN = requireEnv('APP_ORIGIN').replace(/\/$/, '');
const TRAFFIC_PATH = requireEnv('TRAFFIC_PATH');
const RUN_LABEL = requireEnv('RUN_LABEL');
const JOBS_PER_VU = parseInt(requireEnv('JOBS_PER_VU'), 10);
const USERS_JSON = requireEnv('USERS_JSON');
const FAILURE_INJECTION = requireEnv('FAILURE_INJECTION');
const SUMMARY_OUT = requireEnv('SUMMARY_OUT');
const VUS_COUNT = parseInt(requireEnv('VUS_COUNT'), 10);

const USERS = JSON.parse(open(USERS_JSON));
const PNG_BYTES = open('/load/fixture.png', 'b');

const generateLatencyMs = new Trend('generate_latency_ms', true);
const acceptedJobs = new Counter('accepted_jobs_202');
const errorsIncl429 = new Counter('errors_incl_429');
const http429Count = new Counter('http_429_count');
const totalRequests = new Counter('total_http_requests');

export const options = {
  scenarios: {
    generate_load: {
      executor: 'per-vu-iterations',
      vus: VUS_COUNT,
      iterations: 1,
      maxDuration: '10m',
    },
  },
  insecureSkipTLSVerify: __ENV.INSECURE_SKIP_TLS_VERIFY === 'true',
};

function recordStatus(status) {
  totalRequests.add(1);
  if (status === 429) {
    http429Count.add(1);
  }
  if (status === 0 || status >= 400) {
    errorsIncl429.add(1);
  }
}

export default function () {
  const user = USERS[(__VU - 1) % USERS.length];
  const loginRes = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({
      email: user.email,
      password: user.password,
      turnstile_token: null,
    }),
    {
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      timeout: '20s',
    }
  );
  recordStatus(loginRes.status);
  const loginOk = check(loginRes, { 'login 200': (r) => r.status === 200 });
  if (!loginOk) {
    return;
  }
  const csrf = loginRes.json('csrf_token');
  const sessionCookie =
    loginRes.cookies.sas_session && loginRes.cookies.sas_session.length > 0
      ? loginRes.cookies.sas_session[0].value
      : null;
  if (sessionCookie === null) {
    return;
  }
  const authCookie = `sas_session=${sessionCookie}`;

  const uploadRes = http.post(
    `${BASE_URL}/api/products`,
    {
      name: `Load Product VU-${__VU}`,
      file: http.file(PNG_BYTES, 'load.png', 'image/png'),
    },
    {
      headers: {
        Origin: APP_ORIGIN,
        'X-CSRF-Token': csrf,
        Cookie: authCookie,
      },
      timeout: '20s',
    }
  );
  recordStatus(uploadRes.status);
  const uploadOk = check(uploadRes, { 'product 201': (r) => r.status === 201 });
  if (!uploadOk) {
    return;
  }
  const productId = uploadRes.json('id');

  for (let i = 0; i < JOBS_PER_VU; i += 1) {
    const idemKey = `k6-${RUN_LABEL}-${__VU}-${i}-${Date.now()}`;
    const body = {
      product_id: productId,
      prompt: `Fictional ad prompt for ${RUN_LABEL} VU ${__VU} job ${i}`,
    };
    if (FAILURE_INJECTION !== 'none') {
      body.failure_injection = FAILURE_INJECTION;
    }
    const genRes = http.post(`${BASE_URL}/api/generate`, JSON.stringify(body), {
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'X-CSRF-Token': csrf,
        'Idempotency-Key': idemKey,
        Cookie: authCookie,
      },
      timeout: '20s',
    });
    recordStatus(genRes.status);
    generateLatencyMs.add(genRes.timings.duration);
    if (genRes.status === 202) {
      acceptedJobs.add(1);
    }
    check(genRes, { 'generate 202': (r) => r.status === 202 });
  }
}

export function handleSummary(data) {
  const out = {
    run_label: RUN_LABEL,
    traffic_path: TRAFFIC_PATH,
    vus: VUS_COUNT,
    jobs_per_vu: JOBS_PER_VU,
    metrics: {
      generate_latency_ms: data.metrics.generate_latency_ms,
      accepted_jobs_202: data.metrics.accepted_jobs_202,
      errors_incl_429: data.metrics.errors_incl_429,
      http_429_count: data.metrics.http_429_count,
      total_http_requests: data.metrics.total_http_requests,
    },
  };
  const files = {};
  files[SUMMARY_OUT] = JSON.stringify(out, null, 2);
  return files;
}
