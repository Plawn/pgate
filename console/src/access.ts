import type { ResourceAccess, SessionInfo } from "./api";
import { duration } from "./format";

export function explain(item: ResourceAccess, role: string, now: number): string {
  const temporary = item.temporary.find((entry) => entry.role === role);
  if (temporary && temporary.expires_at <= now) return "Expired. Refresh access.";
  if (item.roles.includes(role)) {
    const details = [
      temporary ? `Held for another ${duration(temporary.expires_at - now)}.` : "Held by policy.",
      item.read_only_roles?.includes(role) && "Marked read-only.",
      item.forwarding_logins?.includes(role) && "Forwarding allowed to listed destinations.",
      item.step_up && "Additional login requirements apply.",
    ];
    return details.filter(Boolean).join(" ");
  }
  const ask = item.requestable.find((entry) => entry.role === role);
  return ask ? `Requestable for up to ${duration(ask.max_ttl_secs)}.` : "No matching grant.";
}

export function overview(rows: SessionInfo[]) {
  return [
    ["Open sessions", rows.length],
    ["Users", new Set(rows.map((s) => s.sub)).size],
    ["Targets", new Set(rows.map((s) => JSON.stringify([s.resource_kind ?? "database", s.database]))).size],
    ["SSH sessions", rows.filter((s) => s.resource_kind === "ssh").length],
  ] as const;
}
