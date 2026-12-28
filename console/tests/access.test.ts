import { expect, test } from "bun:test";
import { explain } from "../src/access";
import { simulationInventory, type ResourceAccess } from "../src/api";

test("role checks respect expiry, exact roles and additional login requirements", () => {
  const item: ResourceAccess = {
    kind: "database", name: "demo", engine: "postgres", roles: ["read", "temporary"],
    read_only_roles: ["read"], step_up: { acr: ["2"] },
    temporary: [{ role: "temporary", expires_at: 20 }],
    requestable: [{ role: "write", max_ttl_secs: 60 }],
  };
  expect(explain(item, "read", 20)).toContain("read-only");
  expect(explain(item, "read", 20)).toContain("Additional login");
  expect(explain(item, "reader", 20)).toBe("No matching grant.");
  expect(explain(item, "temporary", 20)).toContain("Expired");
  expect(explain(item, "temporary", 19)).toContain("Held");
  expect(explain(item, "write", 20)).toContain("Requestable");
});

test("simulation preserves inventory order, empty targets and distinct SSH logins", () => {
  const db = { name: "shared", engine: "postgres" };
  const host = { name: "shared", engine: "ssh" };
  const hidden = { name: "other", engine: "postgres" };
  const rows = simulationInventory(
    [host, hidden, db],
    [{ ...db, roles: ["reader"] }],
    [{ name: host.name, logins: ["ops"], requestable: [{ login: "deploy", max_ttl_secs: 60 }] }],
  );
  expect(rows.map((item) => item.roles)).toEqual([["ops"], [], ["reader"]]);
  expect(rows.map((item) => item.requestable)).toEqual([[{ role: "deploy", max_ttl_secs: 60 }], [], []]);
});
