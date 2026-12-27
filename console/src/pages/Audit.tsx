import Replay from "../components/Replay";
import { Alert, type TableColumn } from "glass-ui-solid";
import { createResource, createSignal, For, Show } from "solid-js";
import { createStore } from "solid-js/store";
import { audit, type AuditEvent } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { auditQuery, detailText, NO_FILTERS, whenMs, type AuditFilters } from "../format";

const FIELDS: { key: keyof AuditFilters; label: string; placeholder: string; width: string }[] = [
  { key: "user", label: "User", placeholder: "alice", width: "w-36" },
  { key: "sub", label: "Sub", placeholder: "identity id", width: "w-44" },
  { key: "event", label: "Event", placeholder: "pg_session_start", width: "w-48" },
  { key: "database", label: "Database", placeholder: "prod", width: "w-36" },
  { key: "session", label: "Session", placeholder: "session id", width: "w-44" },
  { key: "application", label: "Application", placeholder: "pyle-mcp/", width: "w-44" },
  { key: "since", label: "Since", placeholder: "24h", width: "w-24" },
  { key: "limit", label: "Limit", placeholder: "100", width: "w-24" },
];

export default function Audit() {
  const [filters, setFilters] = createStore<AuditFilters>({ ...NO_FILTERS });
  const [invalid, setInvalid] = createSignal("");
  // The query that was asked: typing does not read, Search does.
  const [query, setQuery] = createSignal("limit=100");
  const [page, { refetch }] = createResource(query, audit);

  const search = (event?: Event) => {
    event?.preventDefault();
    const built = auditQuery(filters, Math.floor(Date.now() / 1000));
    if ("error" in built) return setInvalid(built.error);
    setInvalid("");
    // The same filters again still read again: `since` moves with the clock.
    if (built.query === query()) void refetch();
    else setQuery(built.query);
  };
  const clear = () => {
    setFilters({ ...NO_FILTERS });
    search();
  };

  const [replay, setReplay] = createSignal("");
  const columns: TableColumn<AuditEvent>[] = [
    {
      key: "at_ms",
      header: "When",
      render: (_, row) => <span class="mono whitespace-nowrap">{whenMs(row.at_ms)}</span>,
    },
    { key: "event", header: "Event", render: (_, row) => <span class="mono">{row.event}</span> },
    { key: "username", header: "User", render: (_, row) => row.username ?? "" },
    { key: "database", header: "Database", render: (_, row) => row.database ?? "" },
    { key: "session", header: "Session", render: (_, row) => <>
      <Show when={row.session}>{(id) => <button class="plain-button mono" title="Replay recording" onClick={() => setReplay(id())}>{id()}</button>}</Show>
    </> },
    {
      key: "detail",
      header: "Detail",
      render: (_, row) => <span class="mono break-all opacity-70">{detailText(row.detail)}</span>,
    },
    { key: "instance", header: "Instance" },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="History"
        title="Audit trail"
        description="What pyled recorded, the most recent first, with the filters of `pyle admin audit`."
        actions={<RefreshButton onClick={() => search()} busy={page.loading} />}
      />
      <form class="filter-bar" onSubmit={search}>
        <For each={FIELDS}>
          {(field) => (
            <label class="field">
              <span class="field-label">{field.label}</span>
              <input
                class={`control ${field.width}`}
                name={field.key}
                value={filters[field.key]}
                placeholder={field.placeholder}
                autocomplete="off"
                spellcheck={false}
                onInput={(event) => setFilters(field.key, event.currentTarget.value)}
              />
            </label>
          )}
        </For>
        <button type="submit" class="plain-button">
          Search
        </button>
        <button type="button" class="plain-button" onClick={clear}>
          Clear
        </button>
      </form>
      <Show when={invalid()}>
        <Alert type="warning">{invalid()}</Alert>
      </Show>
      <Show when={replay()} keyed>{(id) => <Replay id={id} dismiss={() => setReplay("")} />}</Show>
      <Listing of={page}>
        {(found) => (
          <>
            <Show when={!found.persisted}>
              <Alert type="info" title="No store">
                This pyled keeps no audit trail in a database: these are the recent events
                of the instance that answered, and they do not survive a restart.
              </Alert>
            </Show>
            <div class="table-wrap">
              <DataTable<AuditEvent>
                columns={columns}
                data={found.events}
                hoverable
                size="sm"
                emptyMessage="No event matches."
              />
            </div>
          </>
        )}
      </Listing>
    </div>
  );
}
