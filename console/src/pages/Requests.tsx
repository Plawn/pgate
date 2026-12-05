import { Badge, type TableColumn } from "glass-ui-solid";
import { createResource, createSignal } from "solid-js";
import { ApiError, requests, type AccessRequest, type RequestFilter } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { duration, relative, when } from "../format";

const VARIANT = {
  pending: "warning",
  approved: "success",
  denied: "error",
  expired: "default",
} as const;

/** Who answered and what follows, for a request that is no longer pending. */
function outcome(request: AccessRequest, now: number): string {
  switch (request.status) {
    case "pending":
      return "";
    case "denied":
      return `by ${request.decided_by}${request.note ? `: ${request.note}` : ""}`;
    default:
      return `by ${request.decided_by}, ${
        request.expires_at === undefined ? "" : `ends ${relative(request.expires_at, now)}`
      }`;
  }
}

export default function Requests() {
  const [filter, setFilter] = createSignal<RequestFilter>("pending");
  const [asked, { refetch }] = createResource(filter, requests);
  const now = () => Math.floor(Date.now() / 1000);

  const columns: TableColumn<AccessRequest>[] = [
    { key: "username", header: "User", sortable: true },
    { key: "database", header: "Database", sortable: true },
    { key: "role", header: "Role", sortable: true },
    { key: "ttl_secs", header: "For", render: (_, row) => duration(row.ttl_secs) },
    { key: "reason", header: "Reason" },
    {
      key: "requested_at",
      header: "Asked",
      sortable: true,
      render: (_, row) => <span title={when(row.requested_at)}>{relative(row.requested_at, now())}</span>,
    },
    {
      key: "status",
      header: "Status",
      sortable: true,
      render: (_, row) => (
        <span class="inline-flex items-center gap-2">
          <Badge variant={VARIANT[row.status]} size="sm">
            {row.status}
          </Badge>
          <span class="text-xs opacity-60">{outcome(row, now())}</span>
        </span>
      ),
    },
    { key: "id", header: "Request", render: (_, row) => <span class="mono">{row.id}</span> },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Access on request"
        title="Access requests"
        description="The requests for a temporary role that wait for an answer. Approving and denying stay in the CLI: `pgate admin approve`, `pgate admin deny`."
        actions={
          <div class="flex items-center gap-3">
            <label class="flex items-center gap-2 text-sm opacity-70">
              <input
                type="checkbox"
                checked={filter() === "all"}
                onChange={(event) => setFilter(event.currentTarget.checked ? "all" : "pending")}
              />
              Answered ones too
            </label>
            <RefreshButton onClick={() => void refetch()} busy={asked.loading} />
          </div>
        }
      />
      <Listing
        of={asked}
        explain={(error) =>
          error instanceof ApiError && error.status === 501
            ? "Access requests need the store of pgated (pgate.store.url), which this one runs without."
            : undefined
        }
      >
        {(rows) => (
          <div class="table-wrap">
            <DataTable<AccessRequest>
              columns={columns}
              data={rows}
              sortable
              hoverable
              size="sm"
              getRowKey={(row) => row.id}
              emptyMessage={filter() === "all" ? "No request yet." : "No request is waiting."}
            />
          </div>
        )}
      </Listing>
    </div>
  );
}
