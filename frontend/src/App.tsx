import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  adjustCreditsAdmin,
  cancelJob,
  fetchAdminAudit,
  fetchAdminJobs,
  fetchAdminUsers,
  fetchCredits,
  fetchJobs,
  fetchMe,
  fetchOutputUrl,
  fetchProducts,
  loginAccount,
  logoutAccount,
  registerAccount,
  submitGenerate,
  uploadProduct
} from "./api";
import type {
  AdminAuditItem,
  AdminJobItem,
  AdminUserItem,
  CreditsSummary,
  JobItem,
  ProductItem,
  UserMe
} from "./types";

type ErrorSource = "initial" | "poll" | "settlement" | "refresh" | "action";

interface AppError {
  source: ErrorSource;
  message: string;
}

const POLL_MS = 5000;
const EDGE_429_BACKOFF_MS = 10000;

function retryWaitMs(err: ApiError): number {
  return err.retryAfterSeconds !== null ? err.retryAfterSeconds * 1000 : EDGE_429_BACKOFF_MS;
}

function formatRetryMessage(err: ApiError, waitMs: number): string {
  const waitSec = Math.ceil(waitMs / 1000);
  return `${err.message} — retrying in ${waitSec}s.`;
}

function newIdempotencyKey(): string {
  return crypto.randomUUID();
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  return "Unexpected error";
}

function creditStatusMessage(job: JobItem): string {
  if (job.state === "queued" || job.state === "running") {
    return `${job.credit_cost} credits reserved (charged only on success and stored output).`;
  }
  if (job.state === "succeeded") {
    return `${job.credit_cost} credits captured (output stored; SIMULATED artifact).`;
  }
  return `${job.credit_cost} credits released back to available balance.`;
}

export function App() {
  const [user, setUser] = useState<UserMe | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);
  const [error, setError] = useState<AppError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [settlementPending, setSettlementPending] = useState(false);

  const userRef = useRef<UserMe | null>(null);
  const isMountedRef = useRef(true);
  const refreshRetryTimerRef = useRef<number | null>(null);
  const initRetryTimerRef = useRef<number | null>(null);

  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const [products, setProducts] = useState<ProductItem[]>([]);
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [credits, setCredits] = useState<CreditsSummary | null>(null);

  const [productName, setProductName] = useState("");
  const [productFile, setProductFile] = useState<File | null>(null);
  const [selectedProductId, setSelectedProductId] = useState("");
  const [prompt, setPrompt] = useState("");

  const [adminUsers, setAdminUsers] = useState<AdminUserItem[]>([]);
  const [adminJobs, setAdminJobs] = useState<AdminJobItem[]>([]);
  const [adminAudit, setAdminAudit] = useState<AdminAuditItem[]>([]);
  const [adjustUserId, setAdjustUserId] = useState("");
  const [adjustDelta, setAdjustDelta] = useState("10");
  const [adjustReason, setAdjustReason] = useState("");

  useEffect(() => {
    userRef.current = user;
  }, [user]);

  const clearRefreshRetryTimer = useCallback(() => {
    if (refreshRetryTimerRef.current !== null) {
      window.clearTimeout(refreshRetryTimerRef.current);
      refreshRetryTimerRef.current = null;
    }
    if (initRetryTimerRef.current !== null) {
      window.clearTimeout(initRetryTimerRef.current);
      initRetryTimerRef.current = null;
    }
  }, []);

  const clearErrorFor = useCallback((...sources: ErrorSource[]) => {
    setError((cur) => (cur !== null && sources.includes(cur.source) ? null : cur));
  }, []);

  const handleSessionExpired = useCallback(() => {
    clearRefreshRetryTimer();
    setSettlementPending(false);
    userRef.current = null;
    setUser(null);
    setProducts([]);
    setJobs([]);
    setCredits(null);
    setAdminUsers([]);
    setAdminJobs([]);
    setAdminAudit([]);
    setError({ source: "action", message: "Your session expired. Please sign in again." });
  }, [clearRefreshRetryTimer]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      clearRefreshRetryTimer();
    };
  }, [clearRefreshRetryTimer]);

  const refreshSettlementData = useCallback(async (activeUser: UserMe) => {
    const creditInfo = await fetchCredits();
    if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
    setCredits(creditInfo);
    if (activeUser.role === "admin") {
      const [uList, jList, aList] = await Promise.all([
        fetchAdminUsers(),
        fetchAdminJobs(),
        fetchAdminAudit()
      ]);
      if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
      setAdminUsers(uList);
      setAdminJobs(jList);
      setAdminAudit(aList);
    }
  }, []);

  const refreshData = useCallback(async (activeUser: UserMe) => {
    const [prodList, jobList, creditInfo] = await Promise.all([
      fetchProducts(),
      fetchJobs(),
      fetchCredits()
    ]);
    if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
    setProducts(prodList);
    setJobs(jobList);
    setCredits(creditInfo);
    setSelectedProductId((cur) => (cur ? cur : prodList.length > 0 ? prodList[0].id : ""));
    if (activeUser.role === "admin") {
      const [uList, jList, aList] = await Promise.all([
        fetchAdminUsers(),
        fetchAdminJobs(),
        fetchAdminAudit()
      ]);
      if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
      setAdminUsers(uList);
      setAdminJobs(jList);
      setAdminAudit(aList);
    }
  }, []);

  const refreshWithRetry = useCallback(
    async (activeUser: UserMe, source: "initial" | "refresh") => {
      clearRefreshRetryTimer();
      try {
        await refreshData(activeUser);
        if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
        setSettlementPending(false);
        clearErrorFor("initial", "refresh", "settlement");
      } catch (err: unknown) {
        if (!isMountedRef.current || userRef.current?.id !== activeUser.id) return;
        if (err instanceof ApiError && err.status === 401) {
          handleSessionExpired();
          return;
        }
        if (err instanceof ApiError && err.status === 429) {
          const waitMs = retryWaitMs(err);
          setError({ source, message: formatRetryMessage(err, waitMs) });
          refreshRetryTimerRef.current = window.setTimeout(() => {
            void refreshWithRetry(activeUser, source);
          }, waitMs);
          return;
        }
        setError({ source, message: errorMessage(err) });
      }
    },
    [clearErrorFor, clearRefreshRetryTimer, handleSessionExpired, refreshData]
  );

  useEffect(() => {
    let active = true;

    const loadInitial = async () => {
      try {
        const me = await fetchMe();
        if (!active) return;
        userRef.current = me;
        setUser(me);
        setLoadingAuth(false);
        await refreshWithRetry(me, "initial");
      } catch (err: unknown) {
        if (!active) return;
        if (err instanceof ApiError && err.status === 401) {
          userRef.current = null;
          setUser(null);
          clearErrorFor("initial");
        } else if (err instanceof ApiError && err.status === 429) {
          const waitMs = retryWaitMs(err);
          setError({ source: "initial", message: formatRetryMessage(err, waitMs) });
          initRetryTimerRef.current = window.setTimeout(() => {
            void loadInitial();
          }, waitMs);
        } else {
          setError({ source: "initial", message: errorMessage(err) });
        }
      } finally {
        if (active) setLoadingAuth(false);
      }
    };

    void loadInitial();
    return () => {
      active = false;
      if (initRetryTimerRef.current !== null) {
        window.clearTimeout(initRetryTimerRef.current);
        initRetryTimerRef.current = null;
      }
    };
  }, [clearErrorFor, refreshWithRetry]);

  const hasActiveJobs = jobs.some((j) => j.state === "queued" || j.state === "running");

  useEffect(() => {
    if (user === null || !hasActiveJobs) return;
    let cancelled = false;
    let timerId: number | null = null;

    const schedule = (delayMs: number) => {
      if (cancelled) return;
      timerId = window.setTimeout(() => {
        void tick();
      }, delayMs);
    };

    const tick = async () => {
      try {
        const jobList = await fetchJobs();
        if (cancelled) return;
        setJobs(jobList);
        clearErrorFor("poll");
        const stillActive = jobList.some((j) => j.state === "queued" || j.state === "running");
        if (!stillActive) {
          // Hand off credit/admin refresh to a dedicated effect so cancelling this
          // polling effect when hasActiveJobs flips false cannot drop settlement errors.
          setSettlementPending(true);
          return;
        }
        schedule(POLL_MS);
      } catch (err: unknown) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          handleSessionExpired();
          return;
        }
        if (err instanceof ApiError && err.status === 429) {
          const waitMs = retryWaitMs(err);
          setError({ source: "poll", message: formatRetryMessage(err, waitMs) });
          schedule(waitMs);
          return;
        }
        setError({ source: "poll", message: errorMessage(err) });
        schedule(POLL_MS);
      }
    };

    schedule(POLL_MS);
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [user, hasActiveJobs, clearErrorFor, handleSessionExpired]);

  useEffect(() => {
    if (user === null || !settlementPending) return;
    let cancelled = false;
    let timerId: number | null = null;
    const activeUser = user;

    const runSettlement = async () => {
      try {
        await refreshSettlementData(activeUser);
        if (cancelled) return;
        clearErrorFor("settlement");
        setSettlementPending(false);
      } catch (err: unknown) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          handleSessionExpired();
          return;
        }
        if (err instanceof ApiError && err.status === 429) {
          const waitMs = retryWaitMs(err);
          setError({ source: "settlement", message: formatRetryMessage(err, waitMs) });
          timerId = window.setTimeout(() => {
            void runSettlement();
          }, waitMs);
          return;
        }
        setError({ source: "settlement", message: errorMessage(err) });
        timerId = window.setTimeout(() => {
          void runSettlement();
        }, POLL_MS);
      }
    };

    void runSettlement();
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [user, settlementPending, refreshSettlementData, clearErrorFor, handleSessionExpired]);

  async function handleAuthSubmit(ev: FormEvent) {
    ev.preventDefault();
    clearErrorFor("action");
    setNotice(null);
    try {
      if (authMode === "register") {
        const res = await registerAccount(email, password);
        setNotice(res.message);
        setAuthMode("login");
      } else {
        const me = await loginAccount(email, password);
        userRef.current = me;
        setUser(me);
        setPassword("");
        await refreshWithRetry(me, "refresh");
      }
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleLogout() {
    if (user === null) return;
    clearErrorFor("action");
    setNotice(null);
    try {
      await logoutAccount(user.csrf_token);
      clearRefreshRetryTimer();
      setSettlementPending(false);
      userRef.current = null;
      setUser(null);
      setError(null);
      setProducts([]);
      setJobs([]);
      setCredits(null);
      setAdminUsers([]);
      setAdminJobs([]);
      setAdminAudit([]);
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleUpload(ev: FormEvent) {
    ev.preventDefault();
    if (user === null || productFile === null) {
      setError({ source: "action", message: "Choose a PNG, JPEG, or WebP product image first." });
      return;
    }
    clearErrorFor("action");
    setNotice(null);
    try {
      const created = await uploadProduct(productName, productFile, user.csrf_token);
      setProductName("");
      setProductFile(null);
      setSelectedProductId(created.id);
      setNotice(`Uploaded product "${created.name}".`);
      await refreshWithRetry(user, "refresh");
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleGenerate(ev: FormEvent) {
    ev.preventDefault();
    if (user === null || !selectedProductId) {
      setError({ source: "action", message: "Upload and select a product first." });
      return;
    }
    clearErrorFor("action");
    setNotice(null);
    try {
      const key = newIdempotencyKey();
      const result = await submitGenerate(selectedProductId, prompt, key, user.csrf_token);
      setPrompt("");
      setNotice(
        `Job ${result.job_id} queued (${result.credit_cost} credits reserved; SIMULATED generator).`
      );
      await refreshWithRetry(user, "refresh");
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleCancel(jobId: string) {
    if (user === null) return;
    clearErrorFor("action");
    try {
      await cancelJob(jobId, user.csrf_token);
      setNotice(`Job ${jobId} cancelled and reserved credits released.`);
      await refreshWithRetry(user, "refresh");
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleDownload(jobId: string) {
    clearErrorFor("action");
    try {
      const out = await fetchOutputUrl(jobId);
      window.open(out.download_url, "_blank", "noopener,noreferrer");
      setNotice(`Opened short-lived download link (expires in ${out.expires_in_seconds}s).`);
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  async function handleAdminAdjust(ev: FormEvent) {
    ev.preventDefault();
    if (user === null) return;
    clearErrorFor("action");
    setNotice(null);
    const parsedDelta = Number.parseInt(adjustDelta, 10);
    if (Number.isNaN(parsedDelta) || parsedDelta === 0) {
      setError({ source: "action", message: "Delta must be a non-zero integer." });
      return;
    }
    try {
      await adjustCreditsAdmin(adjustUserId.trim(), parsedDelta, adjustReason.trim(), user.csrf_token);
      setAdjustReason("");
      setNotice("Credit adjustment recorded and audited.");
      await refreshWithRetry(user, "refresh");
    } catch (err: unknown) {
      setError({ source: "action", message: errorMessage(err) });
    }
  }

  if (loadingAuth) {
    return <main className="shell">Loading session...</main>;
  }

  return (
    <main className="shell">
      <div className="banner">
        <strong>FICTIONAL / SIMULATED environment:</strong> Accounts and credits are fictional; generated
        outputs are deterministic <strong>SIMULATED</strong> artifacts (30–90 s), not real video.
      </div>

      <header className="header">
        <div>
          <h1 className="title-tight">Ad-Video Studio</h1>
          <div className="muted">Same-origin API · Transactional credit reservations</div>
        </div>
        {user !== null && (
          <div>
            <span className="muted">{user.email} ({user.role})</span>
            <button type="button" className="secondary" onClick={() => { void refreshWithRetry(user, "refresh"); }}>
              Refresh
            </button>
            <button type="button" className="secondary" onClick={handleLogout}>
              Log out
            </button>
          </div>
        )}
      </header>

      {error !== null && <div className="error" role="alert">{error.message}</div>}
      {notice !== null && <div className="notice">{notice}</div>}

      {user === null ? (
        <section className="card auth-card">
          <h2 className="card-title">{authMode === "login" ? "Sign in" : "Create account"}</h2>
          <form onSubmit={handleAuthSubmit}>
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={authMode === "register" ? 10 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <button type="submit">{authMode === "login" ? "Sign in" : "Register"}</button>
            <button
              type="button"
              className="secondary"
              onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}
            >
              {authMode === "login" ? "Need an account?" : "Back to sign in"}
            </button>
          </form>
        </section>
      ) : (
        <>
          <div className="grid">
            <section className="card">
              <h2 className="card-title">Credits</h2>
              <p className="metric-line">
                <strong>Available:</strong> {credits ? credits.available_balance : "—"} credits
              </p>
              <p className="metric-line">
                <strong>Reserved (in flight):</strong> {credits ? credits.reserved_balance : "—"} credits
              </p>
              <p className="muted">Cost per job: {user.job_credit_cost} credits.</p>
            </section>

            <section className="card">
              <h2 className="card-title">Upload Product Image</h2>
              <form onSubmit={handleUpload}>
                <label htmlFor="prod-name">Product name</label>
                <input
                  id="prod-name"
                  required
                  maxLength={120}
                  value={productName}
                  onChange={(e) => setProductName(e.target.value)}
                />
                <label htmlFor="prod-file">Image (PNG, JPEG, WebP only)</label>
                <input
                  id="prod-file"
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  required
                  onChange={(e) => setProductFile(e.target.files ? e.target.files[0] : null)}
                />
                <button type="submit">Upload product</button>
              </form>
            </section>
          </div>

          <section className="card">
            <h2 className="card-title">Generate Ad Video (SIMULATED)</h2>
            <form onSubmit={handleGenerate}>
              <label htmlFor="gen-product">Product</label>
              <select
                id="gen-product"
                required
                value={selectedProductId}
                onChange={(e) => setSelectedProductId(e.target.value)}
              >
                <option value="">Select a product</option>
                {products.map((p) => (
                  <option key={p.id} value={p.id}>{p.name} ({p.content_type})</option>
                ))}
              </select>
              <label htmlFor="gen-prompt">Ad brief (untrusted input)</label>
              <textarea
                id="gen-prompt"
                required
                rows={3}
                maxLength={1000}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
              />
              <button type="submit">
                Generate ({user.job_credit_cost} credits reserved)
              </button>
            </form>
          </section>

          <section className="card">
            <h2 className="card-title">Jobs</h2>
            {jobs.length === 0 ? (
              <p className="muted">No jobs submitted yet.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>State</th>
                    <th>Credits</th>
                    <th>Attempt</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((job) => (
                    <tr key={job.id}>
                      <td><code>{job.id.slice(0, 8)}</code></td>
                      <td>
                        <span className={`badge badge-${job.state}`}>{job.state}</span>
                        {job.error_code && <div className="muted">{job.error_code}</div>}
                      </td>
                      <td>{creditStatusMessage(job)}</td>
                      <td>{job.attempt} / {job.max_retries + 1}</td>
                      <td>
                        {job.state === "queued" && (
                          <button type="button" className="danger" onClick={() => handleCancel(job.id)}>
                            Cancel
                          </button>
                        )}
                        {job.state === "succeeded" && job.has_output && (
                          <button type="button" onClick={() => handleDownload(job.id)}>
                            Download output
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="card">
            <h2 className="card-title">Credit Ledger History</h2>
            {credits && credits.ledger.length > 0 ? (
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Available Δ</th>
                    <th>Reserved Δ</th>
                    <th>Reason</th>
                    <th>Job</th>
                  </tr>
                </thead>
                <tbody>
                  {credits.ledger.map((entry) => (
                    <tr key={entry.id}>
                      <td>{entry.entry_type}</td>
                      <td>{entry.available_delta}</td>
                      <td>{entry.reserved_delta}</td>
                      <td>{entry.reason}</td>
                      <td>{entry.job_id ? <code>{entry.job_id.slice(0, 8)}</code> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="muted">No ledger entries.</p>
            )}
          </section>

          {user.role === "admin" && (
            <section className="card">
              <h2 className="card-title">Admin Area (Audit-Logged)</h2>
              <form onSubmit={handleAdminAdjust} className="admin-adjust-form">
                <label htmlFor="adj-uid">User UUID</label>
                <input id="adj-uid" required value={adjustUserId} onChange={(e) => setAdjustUserId(e.target.value)} />
                <label htmlFor="adj-delta">Credit delta (integer, non-zero)</label>
                <input id="adj-delta" type="number" required value={adjustDelta} onChange={(e) => setAdjustDelta(e.target.value)} />
                <label htmlFor="adj-reason">Reason (min 5 chars)</label>
                <input id="adj-reason" required minLength={5} value={adjustReason} onChange={(e) => setAdjustReason(e.target.value)} />
                <button type="submit">Apply credit adjustment</button>
              </form>

              <h3>Users ({adminUsers.length})</h3>
              <table>
                <thead>
                  <tr><th>ID</th><th>Email</th><th>Role</th><th>Available</th><th>Reserved</th></tr>
                </thead>
                <tbody>
                  {adminUsers.map((u) => (
                    <tr key={u.id}>
                      <td><code>{u.id}</code></td>
                      <td>{u.email}</td>
                      <td>{u.role}</td>
                      <td>{u.available_balance}</td>
                      <td>{u.reserved_balance}</td>
                    </tr>
                  ))}
                </tbody>
              </table>

              <h3>Recent Jobs ({adminJobs.length})</h3>
              <table>
                <thead>
                  <tr><th>Job</th><th>User</th><th>State</th><th>Fence</th><th>Attempt</th></tr>
                </thead>
                <tbody>
                  {adminJobs.map((j) => (
                    <tr key={j.id}>
                      <td><code>{j.id.slice(0, 8)}</code></td>
                      <td><code>{j.user_id.slice(0, 8)}</code></td>
                      <td><span className={`badge badge-${j.state}`}>{j.state}</span></td>
                      <td>{j.fencing_token}</td>
                      <td>{j.attempt}</td>
                    </tr>
                  ))}
                </tbody>
              </table>

              <h3>Audit Log ({adminAudit.length})</h3>
              <table>
                <thead>
                  <tr><th>Action</th><th>Actor</th><th>Target</th><th>Request ID</th></tr>
                </thead>
                <tbody>
                  {adminAudit.map((a) => (
                    <tr key={a.id}>
                      <td>{a.action}</td>
                      <td>{a.actor_role}</td>
                      <td><code>{a.target_id.slice(0, 12)}</code></td>
                      <td><code>{a.request_id ? a.request_id.slice(0, 12) : "—"}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </>
      )}
    </main>
  );
}
