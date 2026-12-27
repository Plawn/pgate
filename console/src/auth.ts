// Login of the console: Authorization Code + PKCE with the identity provider
// pyled names, in the browser. The tokens stay in sessionStorage: they go
// with the tab.

import { UserManager, WebStorageStateStore, type User } from "oidc-client-ts";
import { createSignal } from "solid-js";
import { BASE, ROUTES, returnPath } from "./routes";

export type Status =
  /** Asking pyled where to log in. */
  | "loading"
  /** No login in this tab. */
  | "anonymous"
  /** Logged in; pyled has not said yet whether the console opens. */
  | "checking"
  /** An administrator, the console is open. */
  | "open"
  /** Logged in, not an administrator. */
  | "refused"
  /** The console is turned off, or pyled cannot be reached. */
  | "error";

type Permission = "request" | "decide" | "close_session" | "follow_ssh" | "simulate";
export const can = (action: Permission) => opened()?.permissions?.includes(action) ?? false;

export interface Opened {
  permissions?: Permission[];
  username: string;
  version: string;
}

const [status, setStatus] = createSignal<Status>("loading");
const [opened, setOpened] = createSignal<Opened | null>(null);
const [problem, setProblem] = createSignal<string | null>(null);

export { status, opened, problem };

let manager: UserManager | null = null;
let initialization: Promise<void> | null = null;

function valid(user: User | null): User | null {
  return user && !user.expired && user.access_token ? user : null;
}

function message(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

/** Asks pyled for the console of this user: 200 for an administrator. */
async function open(user: User): Promise<void> {
  setStatus("checking");
  const response = await fetch("/api/v1/admin/console", {
    headers: { Accept: "application/json", Authorization: `Bearer ${user.access_token}` },
    cache: "no-store",
  });
  if (response.ok) {
    setOpened((await response.json()) as Opened);
    setStatus("open");
  } else if (response.status === 403) {
    const body = (await response.json().catch(() => null)) as { error?: string } | null;
    setProblem(body?.error ?? "This account may not open the console.");
    setStatus("refused");
  } else if (response.status === 401) {
    await manager?.removeUser();
    setStatus("anonymous");
  } else {
    throw new Error(`pyled answered ${response.status} to the console.`);
  }
}

export function initialize(): Promise<void> {
  initialization ??= (async () => {
    try {
      const response = await fetch("/api/v1/console", {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (response.status === 404) throw new Error("The web console is turned off on this pyled.");
      if (!response.ok) throw new Error(`Cannot read the login settings (${response.status}).`);
      const config = (await response.json()) as { issuer: string; client_id: string };
      const here = `${window.location.origin}${BASE}`;
      manager = new UserManager({
        authority: config.issuer,
        client_id: config.client_id,
        redirect_uri: `${here}${ROUTES.authCallback}`,
        post_logout_redirect_uri: `${here}/`,
        response_type: "code",
        scope: "openid",
        // With the refresh token; no hidden frame, the page allows none.
        automaticSilentRenew: true,
        monitorSession: false,
        loadUserInfo: false,
        stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
        userStore: new WebStorageStateStore({ store: window.sessionStorage }),
      });
      const signedOut = () => {
        setOpened(null);
        setStatus("anonymous");
      };
      manager.events.addUserUnloaded(signedOut);
      manager.events.addAccessTokenExpired(signedOut);

      // The callback page finishes the login itself.
      if (window.location.pathname === `${BASE}${ROUTES.authCallback}`) return;
      const user = valid(await manager.getUser());
      if (user) await open(user);
      else setStatus("anonymous");
    } catch (error) {
      setProblem(message(error, "Cannot start the console."));
      setStatus("error");
    }
  })();
  return initialization;
}

/** The token of the next API call; `null` once the login is over. */
export async function accessToken(): Promise<string | null> {
  await initialize();
  const user = valid((await manager?.getUser()) ?? null);
  if (!user && status() === "open") {
    setOpened(null);
    setStatus("anonymous");
  }
  return user?.access_token ?? null;
}

/** pyled stopped accepting the login (expired, locked, role withdrawn). */
export async function closed(reason: string, refused: boolean): Promise<void> {
  setOpened(null);
  setProblem(reason);
  if (refused) {
    setStatus("refused");
  } else {
    await manager?.removeUser();
    setStatus("anonymous");
  }
}

export async function signIn(): Promise<void> {
  await initialize();
  if (!manager) return;
  const { pathname, search } = window.location;
  await manager.signinRedirect({ state: { returnTo: `${pathname}${search}` } });
}

/** Ends the redirect from the identity provider; returns where to go. */
export async function completeSignIn(): Promise<string> {
  await initialize();
  if (!manager) throw new Error(problem() ?? "The console is not available.");
  const user = await manager.signinRedirectCallback();
  return returnPath((user.state as { returnTo?: unknown } | undefined)?.returnTo);
}

export async function signOut(): Promise<void> {
  await initialize();
  await manager?.signoutRedirect();
}
