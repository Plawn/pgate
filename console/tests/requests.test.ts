import { expect, test } from "bun:test";
import type * as Solid from "solid-js";
import { resourceId, requestsPath, type RequestFilter } from "../src/api";

// Bun resolves "solid-js" to its SSR build; load the browser runtime explicitly
// so createResource matches what the console runs in the browser.
const solidBrowser: string = "solid-js/dist/solid.js";
const solid = (await import(solidBrowser)) as typeof Solid;

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

test("requestsPath turns the explicit filter into the API query", () => {
  expect(requestsPath("pending")).toBe("/api/v1/admin/requests");
  expect(requestsPath("all")).toBe("/api/v1/admin/requests?all=true");
});

test("the requests filter loads pending on open, refreshes, and switches back from all", async () => {
  const seen: RequestFilter[] = [];
  const fetcher = async (filter: RequestFilter) => {
    seen.push(filter);
    return filter === "all" ? ["pending-1", "approved-2"] : ["pending-1"];
  };

  let dispose = () => {};
  await new Promise<void>((resolve, reject) => {
    solid.createRoot((cleanup) => {
      dispose = cleanup;
      void (async () => {
        try {
          const [filter, setFilter] = solid.createSignal<RequestFilter>("pending");
          const [asked, { refetch }] = solid.createResource(filter, fetcher);

          await tick();
          expect(seen).toEqual(["pending"]);
          expect(asked()).toEqual(["pending-1"]);

          await refetch();
          expect(seen).toEqual(["pending", "pending"]);

          setFilter("all");
          await tick();
          expect(seen).toEqual(["pending", "pending", "all"]);
          expect(asked()).toEqual(["pending-1", "approved-2"]);

          setFilter("pending");
          await tick();
          expect(seen).toEqual(["pending", "pending", "all", "pending"]);
          expect(asked()).toEqual(["pending-1"]);
          resolve();
        } catch (error) {
          reject(error);
        }
      })();
    });
  });
  dispose();
});

test("resource IDs stay within one API path segment", () => {
  expect(resourceId("a?#")).toEqual("a%3F%23");
  for (const id of ["", ".", "..", "a/b", "a\\b"]) expect(() => resourceId(id)).toThrow();
});
