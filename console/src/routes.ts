// The router is mounted under BASE: the paths below are relative to it, and
// <A> and navigate() add it. location.pathname holds it: stripBase() first.

export const BASE = "/console";

export const ROUTES = {
  sessions: "/",
  resources: "/resources",
  locks: "/locks",
  devices: "/devices",
  requests: "/requests",
  audit: "/audit",
  authCallback: "/auth/callback",
} as const;

export function stripBase(pathname: string): string {
  if (pathname === BASE) return "/";
  if (pathname.startsWith(`${BASE}/`)) return pathname.slice(BASE.length) || "/";
  return pathname;
}

/** Where to land after the login: a page of the console, never elsewhere. */
export function returnPath(asked: unknown): string {
  const inside =
    typeof asked === "string" &&
    (asked === BASE || asked.startsWith(`${BASE}/`)) &&
    !asked.startsWith(`${BASE}${ROUTES.authCallback}`);
  return inside ? asked : `${BASE}/`;
}
