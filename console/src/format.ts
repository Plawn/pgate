// What the tables show, kept apart from the page so it can be tested.

/** `90` → `1m 30s`, like `pgate admin` prints a duration. */
export function duration(seconds: number): string {
  const whole = Math.max(0, Math.floor(seconds));
  const units: [string, number][] = [
    ["d", 86_400],
    ["h", 3_600],
    ["m", 60],
    ["s", 1],
  ];
  const parts: string[] = [];
  let left = whole;
  for (const [unit, size] of units) {
    const count = Math.floor(left / size);
    left -= count * size;
    if (count > 0) parts.push(`${count}${unit}`);
    if (parts.length === 2) break;
  }
  return parts.length ? parts.join(" ") : "0s";
}

/** `30m`, `24h`, `7d`, `90` (seconds) → seconds; `null` when it is not one. */
export function parseDuration(text: string): number | null {
  const match = /^(\d+)\s*([smhd]?)$/.exec(text.trim().toLowerCase());
  if (!match) return null;
  const size = { "": 1, s: 1, m: 60, h: 3_600, d: 86_400 }[match[2] as "" | "s" | "m" | "h" | "d"];
  const seconds = Number(match[1]) * size;
  return Number.isSafeInteger(seconds) && seconds > 0 ? seconds : null;
}

/** Unix seconds → local date and time. */
export function when(unixSeconds: number): string {
  return whenMs(unixSeconds * 1000);
}

export function whenMs(unixMs: number): string {
  const at = new Date(unixMs);
  const two = (value: number) => String(value).padStart(2, "0");
  return (
    `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())} ` +
    `${two(at.getHours())}:${two(at.getMinutes())}:${two(at.getSeconds())}`
  );
}

/** `in 5m`, `3h ago`: an instant seen from `now`, both in Unix seconds. */
export function relative(unixSeconds: number, now: number): string {
  const delta = unixSeconds - now;
  return delta >= 0 ? `in ${duration(delta)}` : `${duration(-delta)} ago`;
}

/** The sessions whose `application_name` holds `text`, case aside; all for a blank one. */
export function byApplication<T extends { application_name?: string }>(rows: T[], text: string): T[] {
  const wanted = text.trim().toLowerCase();
  if (!wanted) return rows;
  return rows.filter((row) => row.application_name?.toLowerCase().includes(wanted) ?? false);
}

/** The fields of an audit event that have no column, as `key=value`. */
export function detailText(detail: Record<string, unknown>): string {
  return Object.entries(detail)
    .map(([key, value]) => `${key}=${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join(" ");
}

export interface AuditFilters {
  user: string;
  sub: string;
  event: string;
  database: string;
  session: string;
  /** A part of the `application_name` of `pg_session_start`, case aside. */
  application: string;
  /** A duration back from now, as `pgate admin audit --since`. */
  since: string;
  limit: string;
}

export const NO_FILTERS: AuditFilters = {
  user: "",
  sub: "",
  event: "",
  database: "",
  session: "",
  application: "",
  since: "",
  limit: "100",
};

/** The query of `GET /api/v1/admin/audit`, or what is wrong with a filter. */
export function auditQuery(filters: AuditFilters, now: number): { query: string } | { error: string } {
  const pairs = new URLSearchParams();
  for (const key of ["user", "sub", "event", "database", "session", "application"] as const) {
    const value = filters[key].trim();
    if (value) pairs.set(key, value);
  }
  if (filters.since.trim()) {
    const back = parseDuration(filters.since);
    if (back === null) return { error: "Since is a duration: 30m, 24h, 7d." };
    pairs.set("since", String(Math.max(0, now - back)));
  }
  if (filters.limit.trim()) {
    const limit = Number(filters.limit.trim());
    if (!Number.isInteger(limit) || limit < 1) return { error: "Limit is a number of events." };
    pairs.set("limit", String(limit));
  }
  return { query: pairs.toString() };
}
