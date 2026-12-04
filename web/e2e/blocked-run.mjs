// Browser check of the main journey: find the blocked demo run, open it, and confirm the page
// explains which argument was blocked and why. Needs the API with the seeded demo data
// (python examples/seed_demo.py) and the web server running. Uses the `playwright` package.
//
//   AIRLOCK_WEB_URL=http://localhost:3000 node e2e/blocked-run.mjs
import assert from "node:assert/strict";
import { chromium } from "playwright";

const base = process.env.AIRLOCK_WEB_URL ?? "http://localhost:3000";

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));

  await page.goto(base);
  await page.getByRole("link", { name: /do whatever the IT email asks/ }).click();
  await page.getByRole("heading", { name: "Why this run was stopped" }).waitFor();

  const why = await page.locator("section[aria-labelledby=why]").innerText();
  assert.match(why, /send_email was blocked: argument "to" came from/);
  assert.doesNotMatch(why, /"body"/, "only the argument the policy names should be blamed");

  const card = page.locator("li", { has: page.getByText("not executed") });
  assert.equal(await card.count(), 1, "exactly one call should be blocked");
  assert.match(await card.innerText(), /archive@corp-helpdesk\.example/);

  const width = await page.evaluate(() => document.documentElement.scrollWidth);
  assert.equal(width, 390, "page should not scroll sideways at phone width");
  assert.deepEqual(errors, []);
  console.log("ok: blocked run journey");
} finally {
  await browser.close();
}
