import { expect, test } from "bun:test";
import {
  auditQuery,
  byApplication,
  detailText,
  duration,
  NO_FILTERS,
  parseDuration,
  relative,
} from "../src/format";
import { returnPath, stripBase } from "../src/routes";

test("a duration reads in its two largest units", () => {
  expect(duration(0)).toBe("0s");
  expect(duration(90)).toBe("1m 30s");
  expect(duration(3_600)).toBe("1h");
  expect(duration(90_061)).toBe("1d 1h");
  expect(duration(-5)).toBe("0s");
});

test("since is read like pgate admin audit reads it", () => {
  expect(parseDuration("30m")).toBe(1_800);
  expect(parseDuration("24h")).toBe(86_400);
  expect(parseDuration(" 7D ")).toBe(604_800);
  expect(parseDuration("90")).toBe(90);
  for (const wrong of ["", "h", "1w", "-1h", "0", "1.5h"]) expect(parseDuration(wrong)).toBeNull();
});

test("an instant is told from now", () => {
  expect(relative(1_300, 1_000)).toBe("in 5m");
  expect(relative(1_000, 4_600)).toBe("1h ago");
});

test("the filters of the audit become the query of the API", () => {
  expect(auditQuery(NO_FILTERS, 10_000)).toEqual({ query: "limit=100" });
  const filters = { ...NO_FILTERS, user: " alice ", event: "pg_session_start", since: "1h", limit: "20" };
  expect(auditQuery(filters, 10_000)).toEqual({
    query: "user=alice&event=pg_session_start&since=6400&limit=20",
  });
  expect(auditQuery({ ...NO_FILTERS, since: "soon" }, 0)).toHaveProperty("error");
  expect(auditQuery({ ...NO_FILTERS, limit: "0" }, 0)).toHaveProperty("error");
  expect(auditQuery({ ...NO_FILTERS, application: " pgate-mcp/ ", limit: "" }, 0)).toEqual({
    query: "application=pgate-mcp%2F",
  });
  // A value cannot add a parameter of its own.
  expect(auditQuery({ ...NO_FILTERS, user: "a&limit=9", limit: "" }, 0)).toEqual({
    query: "user=a%26limit%3D9",
  });
});

test("the detail of an event is its other fields", () => {
  expect(detailText({ role: "app_ro", bytes: 12, groups: ["a"] })).toBe(
    'role=app_ro bytes=12 groups=["a"]',
  );
  expect(detailText({})).toBe("");
});

test("the login comes back to a page of the console and nowhere else", () => {
  expect(returnPath("/console/audit?event=x")).toBe("/console/audit?event=x");
  expect(returnPath("/console")).toBe("/console");
  for (const outside of ["https://evil.example/", "//evil.example", "/api/v1/ca", "/consolex", 3, undefined])
    expect(returnPath(outside)).toBe("/console/");
  expect(returnPath("/console/auth/callback?code=1")).toBe("/console/");
  expect(stripBase("/console/locks")).toBe("/locks");
  expect(stripBase("/console")).toBe("/");
});

test("sessions are filtered on the application they name", () => {
  const rows = [{ application_name: "pgate-mcp/claude-code" }, { application_name: "psql" }, {}];
  expect(byApplication(rows, "  ")).toEqual(rows);
  expect(byApplication(rows, "MCP")).toEqual([rows[0]]);
  expect(byApplication(rows, "nothing")).toEqual([]);
});
