import Simulation from "../components/Simulation";
import { can } from "../auth";
import { createResource, createSignal, For, Show } from "solid-js";
import { resources } from "../api";
import { explain } from "../access";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";

export default function Resources() {
  const [inventory, { refetch }] = createResource(resources);
  const [query, setQuery] = createSignal("");
  const [role, setRole] = createSignal("");
  return (
    <div class="page">
      <PageHeader
        eyebrow="Current login"
        title="My resources"
        description="Databases and SSH hosts visible to your account. Check a role or login against the last response. Device and login checks still apply at connection time."
        actions={<RefreshButton onClick={() => void refetch()} busy={inventory.loading} />}
      />
      <Show when={can("simulate")}><Simulation /></Show>
      <div class="filter-bar">
        <label class="field">Target name
          <input class="control" type="search" value={query()} onInput={(e) => setQuery(e.currentTarget.value)} />
        </label>
        <label class="field">Check role or login
          <input class="control" value={role()} onInput={(e) => setRole(e.currentTarget.value)} />
        </label>
      </div>
      <Listing of={inventory}>
        {(items) => (
          <ul class="grid gap-4 md:grid-cols-2">
            <For each={items.filter((item) => item.name.toLowerCase().includes(query().trim().toLowerCase()))}
              fallback={<li>No matching resources visible to this login.</li>}>
              {(item) => (
                <li class="rounded-xl border border-current/20 p-5 space-y-3">
                  <h2 class="font-semibold">{item.name} · {item.engine}</h2>
                  <p>Held · {item.roles.join(", ") || "None"}</p>
                  <p>Requestable · {item.requestable.map((r) => r.role).join(", ") || "None"}</p>
                  <Show when={role().trim()}>
                    {(name) => <p role="status">{explain(item, name(), Math.floor(Date.now() / 1000))}</p>}
                  </Show>
                </li>
              )}
            </For>
          </ul>
        )}
      </Listing>
    </div>
  );
}
