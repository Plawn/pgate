import { Alert, Spinner } from "glass-ui-solid";
import { createSignal, Match, Show, Switch, type JSX } from "solid-js";
import { problem, signIn, signOut, status } from "../auth";

/** Lets the pages through for an administrator, and tells the others why not. */
export default function Gate(props: { children: JSX.Element }) {
  const [failure, setFailure] = createSignal("");
  const run = (action: () => Promise<void>) => () => {
    setFailure("");
    action().catch((error: unknown) =>
      setFailure(error instanceof Error ? error.message : "The identity provider cannot be reached."),
    );
  };

  return (
    <Switch>
      <Match when={status() === "open"}>{props.children}</Match>
      <Match when={status() === "loading" || status() === "checking"}>
        <div class="loading">
          <Spinner size="sm" /> Opening the console…
        </div>
      </Match>
      <Match when={status() === "anonymous"}>
        <div class="gate">
          <h1 class="page-title">pgate console</h1>
          <p class="text-sm leading-6 opacity-60">
            Open sessions, locks, access requests and the audit trail, for the pgate
            administrators. Read-only: locking, closing a session and answering a request
            stay in the <code>pgate</code> CLI.
          </p>
          <Show when={problem() || failure()}>
            <Alert type="warning">{failure() || problem()}</Alert>
          </Show>
          <button type="button" class="plain-button" onClick={run(signIn)}>
            Sign in with SSO
          </button>
        </div>
      </Match>
      <Match when={status() === "refused"}>
        <div class="gate">
          <h1 class="page-title">Not for this account</h1>
          <Alert type="error" title="The console is for the pgate administrators">
            {problem()}
          </Alert>
          <Show when={failure()}>
            <Alert type="warning">{failure()}</Alert>
          </Show>
          <button type="button" class="plain-button" onClick={run(signOut)}>
            Sign out
          </button>
        </div>
      </Match>
      <Match when={status() === "error"}>
        <div class="gate">
          <h1 class="page-title">pgate console</h1>
          <Alert type="error" title="The console cannot start">
            {problem()}
          </Alert>
        </div>
      </Match>
    </Switch>
  );
}
