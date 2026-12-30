export type JobState = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface UserMe {
  id: string;
  email: string;
  role: "user" | "admin";
  csrf_token: string;
  is_fictional: boolean;
  job_credit_cost: number;
}

export interface ProductItem {
  id: string;
  name: string;
  content_type: string;
  size_bytes: number;
  created_at: string;
}

export interface JobItem {
  id: string;
  product_id: string;
  state: JobState;
  credit_cost: number;
  attempt: number;
  max_retries: number;
  is_simulated: boolean;
  error_code: string | null;
  has_output: boolean;
  request_id: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface GenerateResult {
  job_id: string;
  state: string;
  credit_cost: number;
  idempotent_replay: boolean;
  is_simulated: boolean;
}

export interface OutputUrlResult {
  job_id: string;
  download_url: string;
  expires_in_seconds: number;
  is_simulated: boolean;
}

export interface CreditLedgerItem {
  id: string;
  job_id: string | null;
  entry_type: string;
  available_delta: number;
  reserved_delta: number;
  reason: string;
  created_at: string;
}

export interface CreditsSummary {
  available_balance: number;
  reserved_balance: number;
  ledger: CreditLedgerItem[];
  limit: number;
  offset: number;
}

export interface AdminUserItem {
  id: string;
  email: string;
  role: string;
  is_fictional: boolean;
  is_active: boolean;
  available_balance: number;
  reserved_balance: number;
  created_at: string;
}

export interface AdminJobItem {
  id: string;
  user_id: string;
  product_id: string;
  state: JobState;
  credit_cost: number;
  attempt: number;
  fencing_token: number;
  lease_expires_at: string | null;
  error_code: string | null;
  is_simulated: boolean;
  created_at: string;
  completed_at: string | null;
}

export interface AdminAuditItem {
  id: string;
  actor_user_id: string | null;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  request_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}
