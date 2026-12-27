import { type TableColumn } from "glass-ui-solid";
import { createResource, createSignal } from "solid-js";
import { sessions, type SessionInfo } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { byApplication, relative, when } from "../format";

export default function Sessions() {
  const [open, { refetch }] = createResource(sessions);
  // Read on the page, not by pgated: the rows are all here already.
  const [application, setApplication] = createSignal("");
  const now = () => Math.floor(Date.now() / 1000);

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
    { key: "id", header: "Session", render: (_, row) => <span class="mono">{row.id}</span> },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Now"
        title="Open sessions"
        description="Every database session open through pgated, on all its instances. The same as `pgate admin sessions`. The application is what the client says it is, not a proof."
        actions={<RefreshButton onClick={() => void refetch()} busy={open.loading} />}
      />
      <div class="filter-bar">
        <label class="field">
          <span class="field-label">Application</span>
          <input
            class="control w-48"
            name="application"
            value={application()}
            placeholder="pgate-mcp"
            autocomplete="off"
            spellcheck={false}
            onInput={(event) => setApplication(event.currentTarget.value)}
          />
        </label>
      </div>
      <Listing of={open}>
        {(rows) => (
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
        )}
      </Listing>
    </div>
  );
}
