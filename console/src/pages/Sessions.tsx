import { type TableColumn } from "glass-ui-solid";
import { createResource } from "solid-js";
import { sessions, type SessionInfo } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { relative, when } from "../format";

export default function Sessions() {
  const [open, { refetch }] = createResource(sessions);
  const now = () => Math.floor(Date.now() / 1000);

  const columns: TableColumn<SessionInfo>[] = [
    { key: "username", header: "User", sortable: true },
    { key: "database", header: "Database", sortable: true },
    { key: "role", header: "Role", sortable: true },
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
    { key: "instance", header: "Instance" },
    { key: "id", header: "Session", render: (_, row) => <span class="mono">{row.id}</span> },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Now"
        title="Open sessions"
        description="Every PostgreSQL session open through pgated, on all its instances. The same as `pgate admin sessions`."
        actions={<RefreshButton onClick={() => void refetch()} busy={open.loading} />}
      />
      <Listing of={open}>
        {(rows) => (
          <div class="table-wrap">
            <DataTable<SessionInfo>
              columns={columns}
              data={rows}
              sortable
              hoverable
              size="sm"
              getRowKey={(row) => row.id}
              emptyMessage="No session is open."
            />
          </div>
        )}
      </Listing>
    </div>
  );
}
