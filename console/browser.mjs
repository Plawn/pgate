// Runs only against the isolated development realm started by quality.yml.
import assert from "node:assert/strict";
import { chromium } from "playwright";
import axe from "axe-core";

const origin = "http://localhost:18080";
const browser = await chromium.launch({
  channel: process.env.PYLE_BROWSER_CHANNEL || undefined,
});

async function contrast(page) {
  await page.evaluate(axe.source);
  const violations = await page.evaluate(async () => {
    const results = await window.axe.run({ runOnly: ["color-contrast"] });
    return results.violations.flatMap((rule) =>
      rule.nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
    );
  });
  assert.deepEqual(violations, []);
}

async function login(account, expected) {
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  const errors = [];
  const writes = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    if (request.url().startsWith(origin + "/api/") && request.method() !== "GET") {
      writes.push(request.method());
    }
  });
  try {
    await page.goto(origin + "/console/");
    const login = page.getByRole("button", { name: "Sign in with SSO" });
    await login.waitFor();
    await contrast(page);
    await page.keyboard.press("Tab");
    assert.equal(await login.evaluate((button) => button === document.activeElement), true);
    await page.keyboard.press("Enter");
    await page.waitForURL("http://localhost:8081/realms/pyle/protocol/openid-connect/auth**");
    await page.locator("#username").fill(account);
    await page.locator("#password").fill(account);
    const permission = page.waitForResponse(origin + "/api/v1/admin/console");
    await page.locator("#kc-login").click();
    assert.equal((await permission).status(), expected);
    if (expected === 403) {
      await page.getByRole("heading", { name: "Not for this account" }).waitFor();
      assert.equal(await page.getByRole("link", { name: "Audit trail" }).count(), 0);
    } else {
      await page.getByRole("heading", { name: "Open sessions" }).waitFor();
      const hosts = page.waitForResponse(origin + "/api/v1/ssh/hosts");
      await page.getByRole("link", { name: "My resources" }).first().click();
      await page.getByRole("heading", { name: "My resources" }).waitFor();
      await page.getByRole("textbox", { name: "Check role or login" }).fill("demo_ro");
      assert.ok([200, 404].includes((await hosts).status()));
      await page.locator("main li").first().waitFor();
      const audit = page.getByRole("link", { name: "Audit trail" }).first();
      await audit.focus();
      await page.keyboard.press("Enter");
      await page.getByRole("heading", { name: "Audit trail" }).waitFor();
      await page.getByRole("textbox").first().waitFor();
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(writes, []);
    console.log("Console SSO and permissions", expected, "OK");
  } finally {
    await page.close();
  }
}

try {
  await login("alice", 403);
  await login("carol", 200);
} finally {
  await browser.close();
}
