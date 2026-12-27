import { createEffect, createResource, onCleanup, Show } from "solid-js";
import { liveOutput } from "../api";

export default function LiveSsh(props: { id: string; dismiss: () => void }) {
  const [page, { refetch }] = createResource(() => liveOutput(props.id));
  createEffect(() => {
    if (page.loading || page.error) return;
    const timer = setTimeout(() => void refetch(), 2000);
    onCleanup(() => clearTimeout(timer));
  });
  return (
    <section class="space-y-2" aria-label="Live SSH output">
      <div class="filter-bar">
        <h2>SSH output · {props.id}</h2>
        <button class="plain-button" onClick={props.dismiss}>Stop watching</button>
      </div>
      <p>Last 16 KiB on this gateway · Refresh every two seconds</p>
      <Show when={!page.error} fallback={<p role="alert">Output unavailable. Check the owning gateway, session status and recording permissions.</p>}>
        <pre class="max-h-96 overflow-auto whitespace-pre-wrap break-all text-sm" tabindex="0">{page.latest?.output || "Waiting for output…"}</pre>
      </Show>
    </section>
  );
}
