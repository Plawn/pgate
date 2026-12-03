import { Alert, Spinner } from "glass-ui-solid";
import { Match, Switch, type JSX, type Resource } from "solid-js";

interface ListingProps<T> {
  of: Resource<T>;
  /** Shown instead of the error of the API, when a page has more to say. */
  explain?: (error: unknown) => string | undefined;
  children: (value: T) => JSX.Element;
}

/** What a page shows of one read of the API: waiting, refused, or the rows. */
export default function Listing<T>(props: ListingProps<T>) {
  const reason = () => {
    const error: unknown = props.of.error;
    return props.explain?.(error) ?? (error instanceof Error ? error.message : "The read failed.");
  };
  return (
    <Switch>
      <Match when={props.of.error !== undefined}>
        <Alert type="error" title="pgated did not answer this">
          {reason()}
        </Alert>
      </Match>
      <Match when={props.of.loading && props.of.latest === undefined}>
        <div class="loading">
          <Spinner size="sm" /> Reading…
        </div>
      </Match>
      <Match when={props.of.latest !== undefined}>{props.children(props.of.latest as T)}</Match>
    </Switch>
  );
}

export function RefreshButton(props: { onClick: () => void; busy: boolean }) {
  return (
    <button type="button" class="plain-button" onClick={props.onClick} disabled={props.busy}>
      {props.busy ? "Reading…" : "Refresh"}
    </button>
  );
}
