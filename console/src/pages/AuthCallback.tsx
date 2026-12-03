import { Alert } from "glass-ui-solid";
import { createSignal, onMount, Show } from "solid-js";
import { completeSignIn } from "../auth";
import { BASE } from "../routes";

export default function AuthCallback() {
  const [error, setError] = createSignal("");

  onMount(async () => {
    try {
      // A full load: the console starts again, with the login in place.
      window.location.replace(await completeSignIn());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The login could not be completed.");
    }
  });

  return (
    <div class="gate">
      <h1 class="page-title">Signing you in</h1>
      <Show when={error()} fallback={<p class="text-sm opacity-60">Finishing the login…</p>}>
        <Alert type="error" title="The login failed">
          {error()}
        </Alert>
        <a class="plain-button" href={`${BASE}/`}>
          Back to the console
        </a>
      </Show>
    </div>
  );
}
