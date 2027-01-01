import type {
  AdminAuditItem,
  AdminJobItem,
  AdminUserItem,
  CreditsSummary,
  GenerateResult,
  JobItem,
  OutputUrlResult,
  ProductItem,
  UserMe
} from "./types";

// All calls use same-origin relative /api/... paths only (ADR-0007, D-7).
export class ApiError extends Error {
  readonly status: number;
  readonly retryAfterSeconds: number | null;

  constructor(status: number, message: string, retryAfterSeconds: number | null = null) {
    super(message);
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function parseRetryAfterSeconds(raw: string | null): number | null {
  if (raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (Number.isNaN(parsed) || parsed < 1) {
    return null;
  }
  return Math.min(parsed, 300);
}

async function requestJson<T>(path: string, init: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: "same-origin"
  });
  let body: unknown = null;
  const contentType = response.headers.get("content-type");
  if (contentType !== null && contentType.includes("application/json")) {
    body = await response.json();
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    if (typeof body === "object" && body !== null && "detail" in body) {
      const candidate = (body as { detail: unknown }).detail;
      if (typeof candidate === "string") {
        detail = candidate;
      }
    }
    throw new ApiError(
      response.status,
      detail,
      parseRetryAfterSeconds(response.headers.get("retry-after"))
    );
  }
  return body as T;
}

export function fetchMe(): Promise<UserMe> {
  return requestJson<UserMe>("/api/auth/me", { method: "GET" });
}

export function registerAccount(email: string, password: string): Promise<{ message: string }> {
  return requestJson<{ message: string }>("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, turnstile_token: null })
  });
}

export function loginAccount(email: string, password: string): Promise<UserMe> {
  return requestJson<UserMe>("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, turnstile_token: null })
  });
}

export function logoutAccount(csrfToken: string): Promise<{ status: string }> {
  return requestJson<{ status: string }>("/api/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": csrfToken }
  });
}

export function fetchProducts(): Promise<ProductItem[]> {
  return requestJson<ProductItem[]>("/api/products", { method: "GET" });
}

export function uploadProduct(name: string, file: File, csrfToken: string): Promise<ProductItem> {
  const form = new FormData();
  form.append("name", name);
  form.append("file", file);
  return requestJson<ProductItem>("/api/products", {
    method: "POST",
    headers: { "X-CSRF-Token": csrfToken },
    body: form
  });
}

export function submitGenerate(
  productId: string,
  prompt: string,
  idempotencyKey: string,
  csrfToken: string
): Promise<GenerateResult> {
  return requestJson<GenerateResult>("/api/generate", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken,
      "Idempotency-Key": idempotencyKey
    },
    body: JSON.stringify({ product_id: productId, prompt })
  });
}

export function fetchJobs(): Promise<JobItem[]> {
  return requestJson<JobItem[]>("/api/jobs", { method: "GET" });
}

export function cancelJob(jobId: string, csrfToken: string): Promise<{ job_id: string; state: string }> {
  return requestJson<{ job_id: string; state: string }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: "POST",
    headers: { "X-CSRF-Token": csrfToken }
  });
}

export function fetchOutputUrl(jobId: string): Promise<OutputUrlResult> {
  return requestJson<OutputUrlResult>(`/api/jobs/${encodeURIComponent(jobId)}/output-url`, {
    method: "GET"
  });
}

export function fetchCredits(): Promise<CreditsSummary> {
  return requestJson<CreditsSummary>("/api/credits", { method: "GET" });
}

export function fetchAdminUsers(): Promise<AdminUserItem[]> {
  return requestJson<AdminUserItem[]>("/api/admin/users", { method: "GET" });
}

export function fetchAdminJobs(): Promise<AdminJobItem[]> {
  return requestJson<AdminJobItem[]>("/api/admin/jobs", { method: "GET" });
}

export function fetchAdminAudit(): Promise<AdminAuditItem[]> {
  return requestJson<AdminAuditItem[]>("/api/admin/audit", { method: "GET" });
}

export function adjustCreditsAdmin(
  userId: string,
  delta: number,
  reason: string,
  csrfToken: string
): Promise<unknown> {
  return requestJson<unknown>("/api/admin/credits/adjust", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken
    },
    body: JSON.stringify({ user_id: userId, delta, reason })
  });
}
