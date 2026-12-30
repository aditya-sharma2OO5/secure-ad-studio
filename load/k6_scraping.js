import http from 'k6/http';
import { sleep } from 'k6';
import { Counter } from 'k6/metrics';

function requireEnv(name) {
  const val = __ENV[name];
  if (val === undefined || val === '') {
    throw new Error(`Missing required k6 env var: ${name}`);
  }
  return val;
}

function getHeaderCI(headers, targetLower) {
  if (!headers) {
    return '';
  }
  const keys = Object.keys(headers);
  for (let i = 0; i < keys.length; i += 1) {
    if (keys[i].toLowerCase() === targetLower) {
      return String(headers[keys[i]]);
    }
  }
  return '';
}

function isFastApiJsonDetail(res) {
  const ct = getHeaderCI(res.headers, 'content-type').toLowerCase();
  if (!ct.includes('application/json')) {
    return false;
  }
  try {
    const parsed = JSON.parse(res.body);
    return parsed !== null && typeof parsed === 'object' && Object.prototype.hasOwnProperty.call(parsed, 'detail');
  } catch (_err) {
    return false;
  }
}

function classifyRejection(res) {
  const status = res.status;
  if (status === 200 || status === 201 || status === 202) {
    return null;
  }
  if (status === 400 || status === 401 || status === 403 || status === 404 || status === 405 || status === 413 || status === 415 || status === 422 || status === 429) {
    const fromApi = isFastApiJsonDetail(res);
    if (!fromApi) {
      return 'edge_blocked';
    }
    if (status === 400 || status === 413 || status === 415 || status === 422) {
      return 'app_validation_rejected';
    }
    return 'app_auth_authz_ratelimit_rejected';
  }
  return 'other_error';
}

const BASE_URL = requireEnv('BASE_URL').replace(/\/$/, '');
const APP_ORIGIN = requireEnv('APP_ORIGIN').replace(/\/$/, '');
const PROFILE = requireEnv('PROFILE');
const USER_EMAIL = requireEnv('USER_EMAIL');
const USER_PASSWORD = requireEnv('USER_PASSWORD');
const ITEMS_COUNT = parseInt(requireEnv('ITEMS_COUNT'), 10);
const SLEEP_SECONDS = parseFloat(requireEnv('SLEEP_SECONDS'));
const SUMMARY_OUT = requireEnv('SUMMARY_OUT');
const RUN_LABEL = requireEnv('RUN_LABEL');

const requestsTotal = new Counter('scrape_requests_total');
const itemsReturned = new Counter('scrape_items_returned');
const blocked403Or429 = new Counter('scrape_blocked_403_429');
const edgeBlocked = new Counter('scrape_edge_blocked');
const appValidationRejected = new Counter('scrape_app_validation_rejected');
const appAuthAuthzRatelimitRejected = new Counter('scrape_app_auth_authz_ratelimit_rejected');
const otherErrors = new Counter('scrape_other_errors');

function recordRejection(res) {
  const kind = classifyRejection(res);
  if (kind === null) {
    return;
  }
  if (kind === 'edge_blocked') {
    edgeBlocked.add(1);
    blocked403Or429.add(1);
  } else if (kind === 'app_validation_rejected') {
    appValidationRejected.add(1);
  } else if (kind === 'app_auth_authz_ratelimit_rejected') {
    appAuthAuthzRatelimitRejected.add(1);
    if (res.status === 403 || res.status === 429) {
      blocked403Or429.add(1);
    }
  } else {
    otherErrors.add(1);
  }
}

export const options = {
  vus: 1,
  iterations: 1,
  insecureSkipTLSVerify: __ENV.INSECURE_SKIP_TLS_VERIFY === 'true',
};

export default function () {
  const loginRes = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({
      email: USER_EMAIL,
      password: USER_PASSWORD,
      turnstile_token: null,
    }),
    {
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      timeout: '15s',
    }
  );
  requestsTotal.add(1);
  if (loginRes.status !== 200) {
    recordRejection(loginRes);
    return;
  }

  for (let i = 0; i < ITEMS_COUNT; i += 1) {
    const endpoint = i % 3 === 0 ? '/api/jobs' : i % 3 === 1 ? '/api/products' : '/api/credits';
    const res = http.get(`${BASE_URL}${endpoint}`, {
      headers: { Origin: APP_ORIGIN },
      timeout: '15s',
    });
    requestsTotal.add(1);
    if (res.status === 200) {
      itemsReturned.add(1);
    } else {
      recordRejection(res);
    }
    if (SLEEP_SECONDS > 0) {
      sleep(SLEEP_SECONDS);
    }
  }
}

export function handleSummary(data) {
  const files = {};
  files[SUMMARY_OUT] = JSON.stringify(
    {
      run_label: RUN_LABEL,
      profile: PROFILE,
      items_requested: ITEMS_COUNT,
      sleep_seconds: SLEEP_SECONDS,
      metrics: {
        scrape_requests_total: data.metrics.scrape_requests_total,
        scrape_items_returned: data.metrics.scrape_items_returned,
        scrape_blocked_403_429: data.metrics.scrape_blocked_403_429,
        scrape_edge_blocked: data.metrics.scrape_edge_blocked,
        scrape_app_validation_rejected: data.metrics.scrape_app_validation_rejected,
        scrape_app_auth_authz_ratelimit_rejected: data.metrics.scrape_app_auth_authz_ratelimit_rejected,
        scrape_other_errors: data.metrics.scrape_other_errors,
      },
    },
    null,
    2
  );
  return files;
}
