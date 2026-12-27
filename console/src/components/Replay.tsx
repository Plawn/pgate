import { createEffect, createResource, createSignal, onCleanup, Show } from "solid-js";
import { recording } from "../api";
import Listing from "./Listing";

export default function Replay(props: { id: string; dismiss: () => void }) {
  const [segment, setSegment] = createSignal(0);
  const [follow, setFollow] = createSignal(false);
  const [page, { refetch }] = createResource(segment, (n) => recording(props.id, n));
  createEffect(() => {
    if (!follow() || page.loading || page.error) return;
    const current = page();
    if (!current || current.lines.some((line) => line.type === "end")) {
      setFollow(false);
      return;
    }
    const timer = setTimeout(() => {
      if (current.segment + 1 < current.segments) setSegment(current.segment + 1);
      else void refetch();
    }, 3000);
    onCleanup(() => clearTimeout(timer));
  });
  return (
    <section aria-label="Recording">
      <div class="filter-bar">
        <h2>Recording · {props.id}</h2>
        <button class="plain-button" onClick={props.dismiss}>Dismiss</button>
        <button class="plain-button" disabled={page.loading} onClick={() => void refetch()}>Reload recording</button>
        <label><input type="checkbox" checked={follow()} onChange={(e) => setFollow(e.currentTarget.checked)} /> Follow archived segments</label>
      </div>
      <Listing of={page}>
        {(data) => (
          <>
            <div class="filter-bar">
              <button class="plain-button" disabled={follow() || data.segment === 0} onClick={() => setSegment(data.segment - 1)}>Previous</button>
              <span>Segment {data.segment + 1} of {data.segments}</span>
              <button class="plain-button" disabled={follow() || data.segment + 1 >= data.segments} onClick={() => setSegment(data.segment + 1)}>Next</button>
            </div>
            {/* JSON quotes control characters. Never interpret terminal output as markup. */}
            <pre class="max-h-96 overflow-auto whitespace-pre-wrap break-all text-sm" tabindex="0">{data.lines.map((line) => JSON.stringify(line)).join("\n")}</pre>
            <Show when={data.lines.some((line) => line.type === "lost")}><p role="alert">This recording contains a gap.</p></Show>
          </>
        )}
      </Listing>
    </section>
  );
}
