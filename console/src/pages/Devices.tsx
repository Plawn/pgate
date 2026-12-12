import { Badge, type TableColumn } from "glass-ui-solid";
import { createResource, createSignal, Show } from "solid-js";
import { devices, type Device } from "../api";
import { DataTable } from "../components/DataTable";
import Listing, { RefreshButton } from "../components/Listing";
import PageHeader from "../components/PageHeader";
import { relative, when } from "../format";

const variant = { pending: "warning", approved: "success", revoked: "error" } as const;

export default function Devices() {
  const [inventory, { refetch }] = createResource(devices);
  const [search, setSearch] = createSignal("");
  const [status, setStatus] = createSignal("");
  const matches = (d: Device) =>
    (!status() || d.status === status()) &&
    [d.label, d.id, d.username, d.sub].some((s) => s.toLowerCase().includes(search().trim().toLowerCase()));

  const columns: TableColumn<Device>[] = [
    {
      key: "username", header: "User", sortable: true,
      render: (_, d) => <span title={d.sub}>{d.username}</span>,
    },
    {
      key: "id", header: "Device fingerprint", sortable: true,
      render: (_, d) => <code class="mono block w-72 break-all select-all whitespace-normal">{d.id}</code>,
    },
    {
      key: "status", header: "Status", sortable: true,
      render: (_, d) => <Badge size="sm" variant={variant[d.status]}>{d.status}</Badge>,
    },
    {
      key: "label", header: "Reported by client", sortable: true,
      render: (_, d) => <div>{d.label}<div class="opacity-70">{d.os} · v{d.version} · {d.key_store}</div></div>,
    },
    {
      key: "tpm_attested", header: "Last TPM proof",
      render: (_, d) => d.tpm_attested ? "Verified" : "None",
    },
    {
      key: "last_seen", header: "Last seen", sortable: true,
      render: (_, d) => <span title={when(d.last_seen)}>{relative(d.last_seen, Math.floor(Date.now() / 1000))}</span>,
    },
    {
      key: "decided_by", header: "Decision",
      render: (_, d) => <div class="max-w-64 break-words whitespace-normal" title={d.decided_at ? when(d.decided_at) : ""}>
        {d.decided_by ?? "—"}<div class="opacity-70">{d.reason}</div>
      </div>,
    },
  ];

  return (
    <div class="page">
      <PageHeader
        eyebrow="Now"
        title="Devices"
        description="Verify the full fingerprint with the owner before approval. Use pgate admin devices approve or revoke in the CLI."
        actions={<RefreshButton onClick={() => void refetch()} busy={inventory.loading} />}
      />
      <Listing of={inventory}>
        {(result) => (
          <Show when={result.enabled} fallback={<p>Device management is disabled on this server.</p>}>
            <div class="filter-bar">
              <label class="field">
                <span class="field-label">Search</span>
                <input class="control w-64" placeholder="User, device or fingerprint" value={search()}
                  onInput={(event) => setSearch(event.currentTarget.value)} />
              </label>
              <label class="field">
                <span class="field-label">Status</span>
                <select class="control" value={status()} onChange={(event) => setStatus(event.currentTarget.value)}>
                  <option value="">All</option>
                  <option value="pending">Pending</option>
                  <option value="approved">Approved</option>
                  <option value="revoked">Revoked</option>
                </select>
              </label>
            </div>
            <div class="table-wrap">
              <DataTable<Device> columns={columns} data={result.devices.filter(matches)}
                sortable hoverable size="sm" getRowKey={(d) => d.id}
                emptyMessage={result.devices.length ? "No matching devices." : "No enrolled devices."} />
            </div>
          </Show>
        )}
      </Listing>
    </div>
  );
}
