import { test, expect } from "@playwright/test";

// PANT-1675: the Inventory tab renders `portunus inventory merge` (stubbed in
// e2e/fixtures/bin/portunus): one column per instance, consumers per
// credential, and the local-only-consumed-elsewhere warning.
test("inventory tab shows credential x instance table and warning", async ({ page }) => {
  await page.goto("/?tab=inventory");
  const view = page.getByTestId("inventory-page");
  await expect(view).toBeVisible();
  await expect(view.getByText("2 instances: mac, hive.")).toBeVisible();

  const warnings = page.getByTestId("inventory-warnings");
  await expect(warnings).toContainText("codex-dostal-oauth is held only locally on mac");

  const rows = page.getByTestId("inventory-row");
  await expect(rows).toHaveCount(2);
  const claude = rows.filter({ hasText: "claude-code-oauth" });
  await expect(claude).toContainText("multica-daemon@hive");
  await expect(claude).toContainText("heimdall-probe@hive");
  await expect(claude).not.toHaveAttribute("data-warn", "true");
  const codex = rows.filter({ hasText: "codex-dostal-oauth" });
  await expect(codex).toHaveAttribute("data-warn", "true");
  await expect(codex).toContainText("global-fallback");

  await page.getByPlaceholder("filter by credential, provider or consumer").fill("multica");
  await expect(rows).toHaveCount(1);
});

test("inventory API is read-only metadata", async ({ request }) => {
  const res = await request.get("/api/inventory");
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  expect(body.identity).toBe("sm_name+provider");
  expect(JSON.stringify(body)).not.toMatch(/value/i);
});
