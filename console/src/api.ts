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
  call<{ enabled: boolean; devices: Device[] }>("/api/v1/admin/devices");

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
  /** What the client said it is (`psql`, `pyle-mcp/claude-code`): a declaration, not a proof. */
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

async function call<T>(path: string, method = "GET", data?: unknown): Promise<T> {
  const token = await accessToken();
  if (!token) throw new ApiError(401, "Your login has ended: sign in again.");
  const response = await fetch(path, {
    method,
    body: data === undefined ? undefined : JSON.stringify(data),
    headers: { ...(data === undefined ? {} : { "Content-Type": "application/json" }), Accept: "application/json", Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (response.ok) return (await response.json()) as T;
  const body = (await response.json().catch(() => null)) as { error?: string } | null;
  const reason = body?.error ?? `pyled answered ${response.status}.`;
  if (response.status === 401) await closed("Your login has ended: sign in again.", false);
  if (method === "GET" && response.status === 403) await closed(reason, true);
  throw new ApiError(response.status, reason);
}

export const sessions = async () =>
  (await call<{ sessions: SessionInfo[] }>("/api/v1/admin/sessions")).sessions;

export const locks = async () => (await call<{ locks: LockInfo[] }>("/api/v1/admin/locks")).locks;

/** `query`: what `auditQuery` built. */
export const audit = (query: string) =>
  call<AuditPage>(`/api/v1/admin/audit${query ? `?${query}` : ""}`);

export type RequestFilter = "pending" | "all";

export const requestsPath = (filter: RequestFilter) =>
  `/api/v1/admin/requests${filter === "all" ? "?all=true" : ""}`;

/** The requests waiting for an answer; `"all"`: the decided ones too. */
export const requests = async (filter: RequestFilter) =>
  (await call<{ requests: AccessRequest[] }>(requestsPath(filter))).requests;

export function resourceId(id: string) {
  if (!id || id === "." || id === ".." || /[/\\]/.test(id)) throw new Error("Invalid resource ID");
  return encodeURIComponent(id);
}

export const requestAccess = (form: FormData) =>
  call<AccessRequest>("/api/v1/requests", "POST", {
    database: form.get("database"),
    role: form.get("role"),
    reason: form.get("reason"),
    ttl_secs: Number(form.get("ttl_secs")),
  });

export const decide = (id: string, decision: "approve" | "deny", reason?: string) =>
  call<AccessRequest>(`/api/v1/admin/requests/${resourceId(id)}/${decision}`, "POST",
    decision === "deny" ? { reason } : undefined);

export const closeSession = (id: string) =>
  call(`/api/v1/admin/sessions/${resourceId(id)}`, "DELETE");

export const recording = (session: string, segment: number) =>
  call<{ segment: number; segments: number; lines: Record<string, unknown>[] }>(
    `/api/v1/admin/sessions/${resourceId(session)}/recording?segment=${segment}`,
  );

export interface ResourceAccess {
  kind: "database" | "ssh";
  name: string;
  engine: string;
  roles: string[];
  requestable: { role: string; max_ttl_secs: number }[];
  temporary: { role: string; expires_at: number }[];
  read_only_roles?: string[];
  forwarding_logins?: string[];
  step_up?: unknown;
}

interface Host {
  name: string;
  logins: string[];
  temporary?: { login: string; expires_at: number }[];
  requestable?: { login: string; max_ttl_secs: number }[];
  forwarding_logins?: string[];
  step_up?: unknown;
}

type Database = Omit<ResourceAccess, "kind" | "requestable" | "temporary"> &
  Partial<Pick<ResourceAccess, "requestable" | "temporary">>;
type Target = Pick<ResourceAccess, "name" | "engine">;

function resourceAccess(databases: Database[], hosts: Host[]): ResourceAccess[] {
  return [
    ...databases.map((db) => ({
      ...db, kind: "database" as const, temporary: db.temporary ?? [], requestable: db.requestable ?? [],
    })),
    ...hosts.map((host) => ({
      kind: "ssh" as const, name: host.name, engine: "ssh", roles: host.logins,
      forwarding_logins: host.forwarding_logins, step_up: host.step_up,
      temporary: (host.temporary ?? []).map(({ login, expires_at }) => ({ role: login, expires_at })),
      requestable: (host.requestable ?? []).map(({ login, max_ttl_secs }) => ({ role: login, max_ttl_secs })),
    })),
  ];
}

export async function resources(): Promise<ResourceAccess[]> {
  const { databases } = await call<{ databases: Database[] }>("/api/v1/databases");
  const { hosts } = await call<{ hosts: Host[] }>("/api/v1/ssh/hosts").catch((error) => {
    if (error instanceof ApiError && error.status === 404) return { hosts: [] };
    throw error;
  });
  return resourceAccess(databases, hosts);
}

// Simulations also list targets with no grants. Keep the catalog order and
// distinguish databases and SSH hosts that share a name.
export function simulationInventory(inventory: Target[], databases: Database[], hosts: Host[]) {
  const key = ({ engine, name }: Target) => JSON.stringify([engine, name]);
  const grants = new Map(resourceAccess(databases, hosts).map((entry) => [key(entry), entry]));
  return inventory.map((target) => grants.get(key(target)) ?? { ...target, roles: [], requestable: [] });
}

export async function simulate(data: FormData) {
  const { lock, inventory, databases, hosts } = await call<{
    lock: "free" | "locked" | "unknown";
    databases: Database[];
    hosts: Host[];
    inventory: Target[];
  }>("/api/v1/admin/policy/simulate", "POST", {
    sub: String(data.get("sub")).trim(),
    username: String(data.get("username")).trim(),
    groups: String(data.get("groups")).split("\n").map((g) => g.trim()).filter(Boolean),
  });
  return { lock, inventory: simulationInventory(inventory, databases, hosts) };
}

export const liveOutput = (id: string) =>
  call<{ output: string }>(`/api/v1/admin/sessions/${resourceId(id)}/live`, "POST");
