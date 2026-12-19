import { test, expect } from "@playwright/test";

// The theme button cycles system -> light -> dark -> system, remembers the choice, and each change runs
// inside one View Transition (the motion kit's themeWipe) unless motion is reduced.

async function countWipes(page: import("@playwright/test").Page) {
  await page.addInitScript(() => {
    (window as any).__vt = 0;
    const orig = (Document.prototype as any).startViewTransition;
    if (orig) (Document.prototype as any).startViewTransition = function (...a: unknown[]) { (window as any).__vt++; return orig.apply(this, a); };
  });
}
// The same stubs search.spec.ts uses, so the page loads without a backend.
async function stubApi(page: import("@playwright/test").Page) {
  await page.route("**/api/vault-status", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ initialized: true }) }));
  await page.route("**/api/registry", (r) => r.fulfill({ status: 200, contentType: "application/json", body: "[]" }));
  await page.route("**/api/leak-status", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ statuses: [] }) }));
  await page.route("**/api/views", (r) => r.fulfill({ status: 200, contentType: "application/json", body: "{}" }));
}
const theme = (page: import("@playwright/test").Page) => page.evaluate(() => document.documentElement.getAttribute("data-theme"));

test.describe("theme button", () => {
  test("cycles system, light, dark with one wipe each, and the choice survives a reload", async ({ page }) => {
    await stubApi(page);
    await countWipes(page);
    await page.goto("/");
    const btn = page.locator("button.theme-btn");
    await expect(btn).toHaveAttribute("aria-label", /system/);
    await btn.click();
    await expect.poll(() => theme(page)).toBe("light");
    await expect(btn).toHaveAttribute("aria-label", /light/);
    await btn.focus();
    await page.keyboard.press("Enter");
    await expect.poll(() => theme(page)).toBe("dark");
    expect(await page.evaluate(() => (window as any).__vt)).toBe(2);
    await page.reload();
    await expect.poll(() => theme(page)).toBe("dark");
    await page.locator("button.theme-btn").click();
    await expect.poll(() => theme(page)).toBeNull();
    expect(await page.evaluate(() => window.localStorage.getItem("portunus-theme"))).toBeNull();
  });

  test("with reduced motion the theme changes at once and no transition starts", async ({ browser }) => {
    const context = await browser.newContext({ reducedMotion: "reduce" });
    const page = await context.newPage();
    await stubApi(page);
    await countWipes(page);
    await page.goto("/");
    await page.locator("button.theme-btn").click();
    await expect.poll(() => theme(page)).toBe("light");
    expect(await page.evaluate(() => (window as any).__vt)).toBe(0);
    await context.close();
  });
});
