import LiveSsh from "../components/LiveSsh";
import { overview } from "../access";
import Replay from "../components/Replay";
import { can } from "../auth";
import { createOperation } from "../components/Operation";
import { type TableColumn } from "glass-ui-solid";
import { createResource, createSignal, For, Show } from "solid-js";
import { closeSession, sessions, type SessionInfo } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { byApplication, relative, when } from "../format";

export default function Sessions() {
  const [open, { refetch }] = createResource(sessions);
  // Read on the page, not by pyled: the rows are all here already.
  const [application, setApplication] = createSignal("");
  const { busy, run, Feedback } = createOperation(() => void refetch());
  const now = () => Math.floor(Date.now() / 1000);

  const [live, setLive] = createSignal("");
  const [replay, setReplay] = createSignal("");
  const columns: TableColumn<SessionInfo>[] = [
    { key: "username", header: "User", sortable: true },
    { key: "database", header: "Target", sortable: true },
    {
      key: "engine",
      header: "Engine",
      sortable: true,
      render: (_, row) =>
        row.resource_kind === "ssh"
          ? <span title="SSH bastion">ssh</span>
          : <span title={row.protocol ?? "postgres"}>{row.engine ?? "postgres"}</span>,
    },
    { key: "role", header: "Role", sortable: true },
    {
      key: "application_name",
      header: "Application",
      sortable: true,
      render: (_, row) => <span class="mono">{row.application_name ?? ""}</span>,
    },
    { key: "client_addr", header: "From", render: (_, row) => <span class="mono">{row.client_addr}</span> },
    {
      key: "started_at",
      header: "Opened",
      sortable: true,
      render: (_, row) => <span title={when(row.started_at)}>{relative(row.started_at, now())}</span>,
    },
    {
      key: "expires_at",
      header: "Ends",
      sortable: true,
      render: (_, row) => <span title={when(row.expires_at)}>{relative(row.expires_at, now())}</span>,
    },
    {
      key: "device_id",
      header: "Device",
      render: (_, row) => row.device_id
        ? <span class="mono" title={row.device_id}>{row.device_id.slice(0, 16)}…</span>
        : "—",
    },
    { key: "instance", header: "Instance" },
    { key: "id", header: "Session", render: (_, row) => <>
      <Show when={row.id}>{(id) => <button class="plain-button mono" title="Replay recording" onClick={() => setReplay(id())}>{id()}</button>}</Show>
      <Show when={row.resource_kind === "ssh" && can("follow_ssh")}>
        <button class="plain-button" onClick={() => setLive(row.id)}>Watch output</button>
      </Show>
      <Show when={can("close_session")}>
        <button class="plain-button" disabled={busy()} onClick={() => {
          if (confirm(`Close session ${row.id} of ${row.username} on ${row.database}?`))
            void run(() => closeSession(row.id), "Session closure requested.");
        }}>Close session</button>
      </Show>
    </> },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Now"
        title="Open sessions"
        description="Every database and SSH session open through pyled, on all its instances. The same as `pyle admin sessions`. The application is what the client says it is, not a proof."
        actions={<RefreshButton onClick={() => void refetch()} busy={open.loading} />}
      />
      <div class="filter-bar">
        <label class="field">
          <span class="field-label">Application</span>
          <input
            class="control w-48"
            name="application"
            value={application()}
            placeholder="pyle-mcp"
            autocomplete="off"
            spellcheck={false}
            onInput={(event) => setApplication(event.currentTarget.value)}
          />
        </label>
      </div>
      <Feedback />
      <Show when={live()} keyed>{(id) => <LiveSsh id={id} dismiss={() => setLive("")} />}</Show>
      <Show when={replay()} keyed>{(id) => <Replay id={id} dismiss={() => setReplay("")} />}</Show>
      <Listing of={open}>
        {(rows) => (
          <>
          <dl class="grid grid-cols-2 gap-3 md:grid-cols-4" aria-label="All open sessions">
            <For each={overview(rows)}>{([label, value]) => (
              <div class="rounded-xl border border-current/20 px-4 py-3">
                <dt class="text-sm">{label}</dt>
                <dd class="text-2xl font-semibold tabular-nums">{value}</dd>
              </div>
            )}</For>
          </dl>
          <div class="table-wrap">
            <DataTable<SessionInfo>
              columns={columns}
              data={byApplication(rows, application())}
              sortable
              hoverable
              size="sm"
              getRowKey={(row) => row.id}
              emptyMessage={application().trim() ? "No session matches." : "No session is open."}
            />
          </div>
          </>
        )}
      </Listing>
    </div>
  );
}
