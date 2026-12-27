import { createSignal, Show } from "solid-js";

export function createOperation(refresh: () => void) {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const [message, setMessage] = createSignal("");
  async function run(action: () => Promise<unknown>, success: string) {
    if (busy()) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action();
      setMessage(success);
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "The operation failed.");
    } finally {
      setBusy(false);
    }
  }
  const Feedback = () => (
    <>
      <Show when={error()}><p role="alert">{error()}</p></Show>
      <p role="status">{busy() ? "Submitting…" : message()}</p>
    </>
  );
  return { busy, run, Feedback };
}
