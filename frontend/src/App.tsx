import { FormEvent, useCallback, useEffect, useState } from "react";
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
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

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

  const refreshData = useCallback(async (activeUser: UserMe) => {
    const [prodList, jobList, creditInfo] = await Promise.all([
      fetchProducts(),
      fetchJobs(),
      fetchCredits()
    ]);
    setProducts(prodList);
    setJobs(jobList);
    setCredits(creditInfo);
    if (prodList.length > 0 && !selectedProductId) {
      setSelectedProductId(prodList[0].id);
    }
    if (activeUser.role === "admin") {
      const [uList, jList, aList] = await Promise.all([
        fetchAdminUsers(),
        fetchAdminJobs(),
        fetchAdminAudit()
      ]);
      setAdminUsers(uList);
      setAdminJobs(jList);
      setAdminAudit(aList);
    }
  }, [selectedProductId]);

  useEffect(() => {
    let active = true;
    fetchMe()
      .then((me) => {
        if (!active) return;
        setUser(me);
        return refreshData(me);
      })
      .catch((err: unknown) => {
        if (!active) return;
        if (err instanceof ApiError && err.status === 401) {
          setUser(null);
        } else {
          setError(errorMessage(err));
        }
      })
      .finally(() => {
        if (active) setLoadingAuth(false);
      });
    return () => {
      active = false;
    };
  }, [refreshData]);

  useEffect(() => {
    if (user === null) return;
    const hasActive = jobs.some((j) => j.state === "queued" || j.state === "running");
    if (!hasActive) return;
    const handle = window.setInterval(() => {
      refreshData(user).catch((err: unknown) => setError(errorMessage(err)));
    }, 3000);
    return () => window.clearInterval(handle);
  }, [user, jobs, refreshData]);

  async function handleAuthSubmit(ev: FormEvent) {
    ev.preventDefault();
    setError(null);
    setNotice(null);
    try {
      if (authMode === "register") {
        const res = await registerAccount(email, password);
        setNotice(res.message);
        setAuthMode("login");
      } else {
        const me = await loginAccount(email, password);
        setUser(me);
        setPassword("");
        await refreshData(me);
      }
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleLogout() {
    if (user === null) return;
    setError(null);
    setNotice(null);
    try {
      await logoutAccount(user.csrf_token);
      setUser(null);
      setProducts([]);
      setJobs([]);
      setCredits(null);
      setAdminUsers([]);
      setAdminJobs([]);
      setAdminAudit([]);
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleUpload(ev: FormEvent) {
    ev.preventDefault();
    if (user === null || productFile === null) {
      setError("Choose a PNG, JPEG, or WebP product image first.");
      return;
    }
    setError(null);
    setNotice(null);
    try {
      const created = await uploadProduct(productName, productFile, user.csrf_token);
      setProductName("");
      setProductFile(null);
      setSelectedProductId(created.id);
      setNotice(`Uploaded product "${created.name}".`);
      await refreshData(user);
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleGenerate(ev: FormEvent) {
    ev.preventDefault();
    if (user === null || !selectedProductId) {
      setError("Upload and select a product first.");
      return;
    }
    setError(null);
    setNotice(null);
    try {
      const key = newIdempotencyKey();
      const result = await submitGenerate(selectedProductId, prompt, key, user.csrf_token);
      setPrompt("");
      setNotice(
        `Job ${result.job_id} queued (${result.credit_cost} credits reserved; SIMULATED generator).`
      );
      await refreshData(user);
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleCancel(jobId: string) {
    if (user === null) return;
    setError(null);
    try {
      await cancelJob(jobId, user.csrf_token);
      setNotice(`Job ${jobId} cancelled and reserved credits released.`);
      await refreshData(user);
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleDownload(jobId: string) {
    setError(null);
    try {
      const out = await fetchOutputUrl(jobId);
      window.open(out.download_url, "_blank", "noopener,noreferrer");
      setNotice(`Opened short-lived download link (expires in ${out.expires_in_seconds}s).`);
    } catch (err: unknown) {
      setError(errorMessage(err));
    }
  }

  async function handleAdminAdjust(ev: FormEvent) {
    ev.preventDefault();
    if (user === null) return;
    setError(null);
    setNotice(null);
    const parsedDelta = Number.parseInt(adjustDelta, 10);
    if (Number.isNaN(parsedDelta) || parsedDelta === 0) {
      setError("Delta must be a non-zero integer.");
      return;
    }
    try {
      await adjustCreditsAdmin(adjustUserId.trim(), parsedDelta, adjustReason.trim(), user.csrf_token);
      setAdjustReason("");
      setNotice("Credit adjustment recorded and audited.");
      await refreshData(user);
    } catch (err: unknown) {
      setError(errorMessage(err));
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
          <h1 style={{ margin: 0 }}>Ad-Video Studio</h1>
          <div className="muted">Same-origin API · Transactional credit reservations</div>
        </div>
        {user !== null && (
          <div>
            <span className="muted">{user.email} ({user.role})</span>
            <button type="button" className="secondary" onClick={() => refreshData(user).catch((e) => setError(errorMessage(e)))}>
              Refresh
            </button>
            <button type="button" className="secondary" onClick={handleLogout}>
              Log out
            </button>
          </div>
        )}
      </header>

      {error !== null && <div className="error" role="alert">{error}</div>}
      {notice !== null && <div className="notice">{notice}</div>}

      {user === null ? (
        <section className="card" style={{ maxWidth: 420 }}>
          <h2 style={{ marginTop: 0 }}>{authMode === "login" ? "Sign in" : "Create account"}</h2>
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
              <h2 style={{ marginTop: 0 }}>Credits</h2>
              <p style={{ margin: "0.25rem 0" }}>
                <strong>Available:</strong> {credits ? credits.available_balance : "—"} credits
              </p>
              <p style={{ margin: "0.25rem 0" }}>
                <strong>Reserved (in flight):</strong> {credits ? credits.reserved_balance : "—"} credits
              </p>
              <p className="muted">Cost per job: {user.job_credit_cost} credits.</p>
            </section>

            <section className="card">
              <h2 style={{ marginTop: 0 }}>Upload Product Image</h2>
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
            <h2 style={{ marginTop: 0 }}>Generate Ad Video (SIMULATED)</h2>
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
            <h2 style={{ marginTop: 0 }}>Jobs</h2>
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
            <h2 style={{ marginTop: 0 }}>Credit Ledger History</h2>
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
              <h2 style={{ marginTop: 0 }}>Admin Area (Audit-Logged)</h2>
              <form onSubmit={handleAdminAdjust} style={{ maxWidth: 480, marginBottom: "1rem" }}>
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
