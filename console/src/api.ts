// The control API of pgated, as the console uses it: reads only. There is no
// function here that writes, and pgated refuses the token of the console on
// every route that does.

import { accessToken, closed } from "./auth";

export interface Device {
  id: string;
  username: string;
  sub: string;
  label: string;
  os: string;
  key_store: string;
  version: string;
  enrolled_at: number;
  last_seen: number;
  tpm_attested: boolean;
  status: "pending" | "approved" | "revoked";
  decided_by: string | null;
  decided_at: number | null;
  reason: string | null;
}

export const devices = () =>
  read<{ enabled: boolean; devices: Device[] }>("/api/v1/admin/devices");

export interface SessionInfo {
  resource_kind?: "database" | "ssh";
  device_id?: string;
  id: string;
  sub: string;
  username: string;
  database: string;
  role: string;
  client_addr: string;
  started_at: number;
  expires_at: number;
  instance: string;
  /** What the client said it is (`psql`, `pgate-mcp/claude-code`): a declaration, not a proof. */
  engine?: string;
  protocol?: string;
  application_name?: string;
}

export interface LockInfo {
  sub: string;
  username: string | null;
  reason: string;
  author: string;
  created_at: number;
  expires_at: number | null;
}

export interface AuditEvent {
  at_ms: number;
  instance: string;
  event: string;
  sub: string | null;
  username: string | null;
  session: string | null;
  database: string | null;
  detail: Record<string, unknown>;
}

export interface AuditPage {
  events: AuditEvent[];
  /** `false`: no store, only what this instance still has in memory. */
  persisted: boolean;
}

export interface AccessRequest {
  id: string;
  sub: string;
  username: string;
  database: string;
  role: string;
  groups: string[];
  reason: string;
  ttl_secs: number;
  requested_at: number;
  status: "pending" | "approved" | "denied" | "expired";
  decided_by?: string;
  decided_at?: number;
  expires_at?: number;
  note?: string;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function read<T>(path: string): Promise<T> {
  const token = await accessToken();
  if (!token) throw new ApiError(401, "Your login has ended: sign in again.");
  const response = await fetch(path, {
    method: "GET",
    headers: { Accept: "application/json", Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (response.ok) return (await response.json()) as T;
  const body = (await response.json().catch(() => null)) as { error?: string } | null;
  const reason = body?.error ?? `pgated answered ${response.status}.`;
  if (response.status === 401) await closed("Your login has ended: sign in again.", false);
  if (response.status === 403) await closed(reason, true);
  throw new ApiError(response.status, reason);
}

export const sessions = async () =>
  (await read<{ sessions: SessionInfo[] }>("/api/v1/admin/sessions")).sessions;

export const locks = async () => (await read<{ locks: LockInfo[] }>("/api/v1/admin/locks")).locks;

/** `query`: what `auditQuery` built. */
export const audit = (query: string) =>
  read<AuditPage>(`/api/v1/admin/audit${query ? `?${query}` : ""}`);

export type RequestFilter = "pending" | "all";

export const requestsPath = (filter: RequestFilter) =>
  `/api/v1/admin/requests${filter === "all" ? "?all=true" : ""}`;

/** The requests waiting for an answer; `"all"`: the decided ones too. */
export const requests = async (filter: RequestFilter) =>
  (await read<{ requests: AccessRequest[] }>(requestsPath(filter))).requests;
