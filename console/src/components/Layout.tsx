import { A, useLocation, type RouteSectionProps } from "@solidjs/router";
import {
  GlassBackground,
  Navbar,
  Sidebar,
  type NavbarItem,
  type SidebarItem,
} from "glass-ui-solid";
import { createSignal, Show } from "solid-js";
import { opened, signOut, status } from "../auth";
import { ROUTES, stripBase } from "../routes";
import Gate from "./Gate";

// The one list of pages: the sidebar and the menu of the navbar come from it.
const NAV = [
  { id: "sessions", label: "Sessions", href: ROUTES.sessions },
  { id: "resources", label: "My resources", href: ROUTES.resources },
  { id: "devices", label: "Devices", href: ROUTES.devices },
  { id: "locks", label: "Locks", href: ROUTES.locks },
  { id: "requests", label: "Access requests", href: ROUTES.requests },
  { id: "audit", label: "Audit trail", href: ROUTES.audit },
];

export default function Layout(props: RouteSectionProps) {
  const location = useLocation();
  const [collapsed, setCollapsed] = createSignal(false);
  const path = () => stripBase(location.pathname);
  const activeId = () =>
    NAV.find((entry) => entry.href !== "/" && path().startsWith(entry.href))?.id ?? "sessions";
  // The page that ends a login is shown whoever asks.
  const callback = () => path().startsWith(ROUTES.authCallback);

  const sidebarItems = (): SidebarItem[] =>
    NAV.map((entry) => ({ id: entry.id, label: entry.label, as: A, href: entry.href }));
  const navbarItems = (): NavbarItem[] =>
    NAV.map((entry) => ({
      label: entry.label,
      as: A,
      href: entry.href,
      active: activeId() === entry.id,
    }));

  return (
    <GlassBackground>
      <Show
        when={status() === "open" && !callback()}
        fallback={
          <main class="min-h-screen px-4 py-5">
            <Show when={callback()} fallback={<Gate>{null}</Gate>}>
              {props.children}
            </Show>
          </main>
        }
      >
        <div class="flex h-screen w-full overflow-hidden">
          <div class="hidden md:block">
            <Sidebar
              items={sidebarItems()}
              activeId={activeId()}
              collapsed={collapsed()}
              onCollapsedChange={setCollapsed}
              header={
                <div class="p-4 text-lg font-bold tracking-wide">
                  {collapsed() ? "P" : "Pyle"}
                </div>
              }
            />
          </div>
          <div class="flex min-w-0 flex-1 flex-col overflow-hidden">
            <header class="console-topbar glass-navbar">
              <Navbar
                class="console-navbar"
                transparent
                brand={
                  <span class="text-sm font-medium opacity-60">
                    Console{opened()?.permissions?.length ? "" : " · read-only"}
                    <span class="hidden sm:inline"> · pyled {opened()?.version}</span>
                  </span>
                }
                items={navbarItems()}
              />
              <div class="shrink-0 pr-4 sm:pr-6 lg:pr-8">
                <button
                  type="button"
                  class="plain-button"
                  title="Sign out"
                  onClick={() => void signOut().catch(() => undefined)}
                >
                  <span class="max-w-36 truncate sm:max-w-56">{opened()?.username}</span>
                  <span class="opacity-50">Sign out</span>
                </button>
              </div>
            </header>
            <main class="min-w-0 flex-1 overflow-y-auto px-4 py-5 sm:p-6 lg:p-8">
              {props.children}
            </main>
          </div>
        </div>
      </Show>
    </GlassBackground>
  );
}
