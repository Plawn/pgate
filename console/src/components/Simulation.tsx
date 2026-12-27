import { createSignal, For, Show } from "solid-js";
import { simulate } from "../api";

export default function Simulation() {
  const [result, setResult] = createSignal<Awaited<ReturnType<typeof simulate>>>();
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const submit = async (event: SubmitEvent & { currentTarget: HTMLFormElement }) => {
    event.preventDefault();
    if (busy()) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      setResult(await simulate(data));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not simulate access.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <details class="rounded-xl border border-current/20 p-5 space-y-3">
      <summary class="cursor-pointer font-semibold">Simulate another login</summary>
      <p>Use a subject ID for temporary grants and locks. Groups are hypothetical. This does not verify the device, login level or SQL action restrictions.</p>
      <form class="filter-bar" onSubmit={submit} onInput={() => { setResult(undefined); setError(""); }}>
        <label class="field">Subject ID<input class="control" disabled={busy()} name="sub" required /></label>
        <label class="field">Username<input class="control" disabled={busy()} name="username" required /></label>
        <label class="field">Groups, one per line<textarea class="control" disabled={busy()} name="groups" /></label>
        <button type="submit" class="plain-button" disabled={busy()}>{busy() ? "Checking…" : "Simulate"}</button>
      </form>
      <Show when={error()}><p role="alert">{error()}</p></Show>
      <Show when={result()}>{(data) => (
        <div class="space-y-3">
          <h3 class="font-semibold">Policy grants · Lock status {data().lock}</h3>
          <Show when={data().lock !== "free"}><p role="alert">Access is blocked regardless of grants.</p></Show>
          <ul class="space-y-2">
            <For each={data().inventory} fallback={<li>Empty gateway catalog.</li>}>{(item) => {
              const db = data().databases.find((entry) => entry.name === item.name && entry.engine === item.engine);
              const host = item.engine === "ssh" && data().hosts.find((entry) => entry.name === item.name);
              const held = host ? host.logins : db?.roles;
              const ask = host ? host.requestable?.map((row) => row.login) : db?.requestable?.map((row) => row.role);
              return <li><strong>{item.name} · {item.engine}</strong> — Held · {held?.join(", ") || "None"} · Requestable · {ask?.join(", ") || "None"}</li>;
            }}</For>
          </ul>
        </div>
      )}</Show>
    </details>
  );
}
