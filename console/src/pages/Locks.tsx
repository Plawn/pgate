import { Badge, type TableColumn } from "glass-ui-solid";
import { createResource, Show } from "solid-js";
import { locks, type LockInfo } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { relative, when } from "../format";

export default function Locks() {
  const [held, { refetch }] = createResource(locks);
  const now = () => Math.floor(Date.now() / 1000);

  const columns: TableColumn<LockInfo>[] = [
    {
      key: "username",
      header: "User",
      sortable: true,
      render: (_, row) => row.username ?? <span class="opacity-40">unknown</span>,
    },
    { key: "sub", header: "Sub", render: (_, row) => <span class="mono">{row.sub}</span> },
    { key: "reason", header: "Reason" },
    { key: "author", header: "By", sortable: true },
    {
      key: "created_at",
      header: "Since",
      sortable: true,
      render: (_, row) => <span title={when(row.created_at)}>{relative(row.created_at, now())}</span>,
    },
    {
      key: "expires_at",
      header: "Until",
      render: (_, row) => (
        <Show when={row.expires_at} fallback={<Badge variant="warning" size="sm">until unlocked</Badge>}>
          {(until) => <span title={when(until())}>{relative(until(), now())}</span>}
        </Show>
      ),
    },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Now"
        title="Locks"
        description="The identities that get no certificate and open no session. The same as `pgate admin locks`; locking and unlocking stay in the CLI."
        actions={<RefreshButton onClick={() => void refetch()} busy={held.loading} />}
      />
      <Listing of={held}>
        {(rows) => (
          <div class="table-wrap">
            <DataTable<LockInfo>
              columns={columns}
              data={rows}
              sortable
              hoverable
              size="sm"
              getRowKey={(row) => row.sub}
              emptyMessage="Nobody is locked."
            />
          </div>
        )}
      </Listing>
    </div>
  );
}
