import fs from "node:fs";
import { test, expect, type Page } from "@playwright/test";
import { STUB_LOG, WRITE_TOKEN } from "../playwright.config";

// GH #257 / PANT-1401: gate + approval controls, the Requests tab, the
// Console filter (?q=), ?project= scoping, and a fill form that survives a
// stray click. The API is mocked with page.route; the routes' own CLI wiring
// is covered by write-credential.spec.ts (stub log) and the Python tests.

function ref(name: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    sm_name: `sm-${name}`,
    kind: "api_key",
    scope: "project",
    org: "acme",
    provider: "stripe",
    project: "web",
    env: "prod",
    state: "enabled",
    approval: "",
    tags: {},
    description: `${name} description`,
    purpose: "",
    injected_as: {},
    group: "",
    related: [],
    repo: "",
    source_files: [],
    ...extra,
  };
}

const REFS = [
  ref("free-reign-card-1", { approval: "required", provider: "privacy", project: "free-reign" }),
  ref("free-reign-card-2", { approval: "required", provider: "privacy", project: "free-reign" }),
  ref("stripe-live", { project: "web" }),
  ref("vercel-token", { state: "requested", provider: "vercel", project: "web" }),
  ref("old-key", { state: "dropped", project: "web" }),
];

const APPROVALS = [
  {
    name: "free-reign-card-1", sm_name: "sm-free-reign-card-1", state: "enabled", gated: true,
    approved: false, approved_by: null, expires_at: null, ticks_left: null, pending: true,
    last_requested_seq: 7, last_requested_ts: "2026-11-20T10:00:00Z",
  },
  {
    name: "free-reign-card-2", sm_name: "sm-free-reign-card-2", state: "enabled", gated: true,
    approved: true, approved_by: "human", expires_at: Math.floor(Date.now() / 1000) + 3600,
    ticks_left: null, pending: false, last_requested_seq: null, last_requested_ts: null,
  },
];

const SHOWN = "c".repeat(64);
type Posted = { url: string; body: Record<string, unknown> };

async function mockApi(page: Page, approvals: unknown[] = APPROVALS): Promise<{ posts: Posted[]; registryUrls: string[] }> {
  const posts: Posted[] = [];
  const registryUrls: string[] = [];
  const json = (body: unknown) => ({ status: 200, contentType: "application/json", body: JSON.stringify(body) });

  await page.route("**/api/vault-status", (r) => r.fulfill(json({ initialized: true })));
  await page.route("**/api/leak-status**", (r) => r.fulfill(json({ statuses: [] })));
  await page.route("**/api/views", (r) => r.fulfill(json({})));
  await page.route("**/api/rotation-status**", (r) => r.fulfill(json({})));
  await page.route("**/api/audit**", (r) => r.fulfill(json([])));
  await page.route("**/api/impact**", (r) => r.fulfill({ status: 502, contentType: "application/json", body: JSON.stringify({ error: "not mocked" }) }));
  await page.route("**/api/registry**", (r) => {
    const url = new URL(r.request().url());
    registryUrls.push(url.search);
    const project = url.searchParams.get("project");
    r.fulfill(json(project ? REFS.filter((x) => x.project === project) : REFS));
  });
  await page.route("**/api/approvals**", (r) => r.fulfill(json(approvals)));
  for (const route of ["gate", "approve", "state", "drop"]) {
    await page.route(`**/api/${route}`, (r) => {
      posts.push({ url: route, body: r.request().postDataJSON() });
      r.fulfill(json({ ok: true, message: `${route} ok` }));
    });
  }
  return { posts, registryUrls };
}

const rows = (page: Page) => page.locator(".console-table-row");

test.describe("vault UI: search, scope, gate, requests (GH #257)", () => {
  test("the Console filter narrows the list and stays in ?q=", async ({ page }) => {
    await mockApi(page);
    await page.goto("/");
    await expect(rows(page)).toHaveCount(REFS.length);

    await page.getByTestId("console-filter").fill("card");
    await expect(rows(page)).toHaveCount(2);
    await expect(page).toHaveURL(/[?&]q=card/);

    await page.getByTestId("console-filter").fill("");
    await expect(rows(page)).toHaveCount(REFS.length);
    await expect(page).not.toHaveURL(/[?&]q=/);
  });

  test("?q=<exact name> filters to that entry and opens it", async ({ page }) => {
    await mockApi(page);
    await page.goto("/?q=free-reign-card-1");
    await expect(page.getByTestId("console-filter")).toHaveValue("free-reign-card-1");
    await expect(rows(page)).toHaveCount(1);
    await expect(page.locator(".drawer")).toContainText("free-reign-card-1");
  });

  test("?project=<name> shows only that project's references", async ({ page }) => {
    const { registryUrls } = await mockApi(page);
    await page.goto("/?project=free-reign");
    await expect(page.getByTestId("scope-banner")).toContainText("free-reign");
    await expect(rows(page)).toHaveCount(2);
    expect(registryUrls.some((s) => s.includes("project=free-reign"))).toBe(true);
  });

  test("rows show the gate; the drawer approves for a chosen time box", async ({ page }) => {
    const { posts } = await mockApi(page);
    await page.goto("/");
    const card1 = rows(page).filter({ hasText: "free-reign-card-1" });
    await expect(card1.locator(".gate-badge")).toContainText("pending");
    await expect(rows(page).filter({ hasText: "free-reign-card-2" }).locator(".gate-badge")).toContainText("approved");
    await expect(rows(page).filter({ hasText: "stripe-live" }).locator(".gate-badge")).toHaveCount(0);

    await card1.click();
    const controls = page.locator(".drawer").getByTestId("gate-controls");
    await controls.getByLabel("approval duration").selectOption("2h");
    await controls.getByRole("button", { name: "Approve" }).click();
    await expect.poll(() => posts.find((p) => p.url === "approve")?.body).toEqual({ name: "free-reign-card-1", ttl: "2h" });

    await controls.getByRole("button", { name: "Remove gate" }).click();
    await expect.poll(() => posts.find((p) => p.url === "gate")?.body).toEqual({ name: "free-reign-card-1", on: false });
  });

  test("with an authenticator enrolled, approving asks for its code", async ({ page }) => {
    const { posts } = await mockApi(page, APPROVALS.map((a) => ({ ...a, factor_required: true })));
    await page.goto("/");
    await rows(page).filter({ hasText: "free-reign-card-1" }).click();
    const controls = page.locator(".drawer").getByTestId("gate-controls");
    const approveBtn = controls.getByRole("button", { name: "Approve", exact: true });
    await expect(approveBtn).toBeDisabled();
    await controls.getByLabel("authenticator code").fill("12 34x56");
    await expect(controls.getByLabel("authenticator code")).toHaveValue("123456");
    await approveBtn.click();
    await expect.poll(() => posts.find((p) => p.url === "approve")?.body).toEqual({
      name: "free-reign-card-1", ttl: "1h", code: "123456",
    });
    await expect(controls.getByLabel("authenticator code")).toHaveValue("");
  });

  test("with an authenticator enrolled, removing the gate sends its code", async ({ page }) => {
    const { posts } = await mockApi(page, APPROVALS.map((a) => ({ ...a, factor_required: true })));
    await page.goto("/");
    await rows(page).filter({ hasText: "free-reign-card-1" }).click();
    const controls = page.locator(".drawer").getByTestId("gate-controls");
    const removeBtn = controls.getByRole("button", { name: "Remove gate" });
    await expect(removeBtn).toBeDisabled();
    await controls.getByLabel("authenticator code").fill("123456");
    await removeBtn.click();
    await expect.poll(() => posts.find((p) => p.url === "gate")?.body).toEqual({
      name: "free-reign-card-1", on: false, code: "123456",
    });
  });

  test("an agent's approval request is shown and approved as one use", async ({ page }) => {
    const request = { id: "0a1b2c3d", requester: "inbox", summary: "inbox asks to pay $12.00 to Acme",
      view: { question: "Use your card?", item_hash: SHOWN, claims: { requester: "inbox", reason: "Pay Acme" } }, expires_in_seconds: 540 };
    const { posts } = await mockApi(page, [{ ...APPROVALS[0], request }, APPROVALS[1]]);
    await page.goto("/?tab=requests");
    const card = page.getByTestId("approval-free-reign-card-1");
    await expect(card.getByTestId("approval-request")).toContainText("Pay Acme");
    await card.getByRole("button", { name: "Approve this request" }).click();
    await expect.poll(() => posts.find((p) => p.url === "approve")?.body).toEqual({
      name: "free-reign-card-1", request: "0a1b2c3d", shown: SHOWN,
    });
  });

  test("a single-use, requester-bound approval says so", async ({ page }) => {
    await mockApi(page, [APPROVALS[0], { ...APPROVALS[1], single_use: true, approved_for: "inbox" }]);
    await page.goto("/?q=free-reign-card-2");
    await expect(page.locator(".drawer").getByTestId("gate-controls")).toContainText("one use, only for inbox");
  });

  test("the approve route passes the code and request id to the CLI, and rejects bad ones", async ({ request }) => {
    const headers = { "X-Portunus-Write-Token": WRITE_TOKEN };
    const post = (data: unknown) => request.post("/api/approve", { data, headers });
    const marker = `e2e-appr-${Date.now()}`;
    expect((await post({ name: marker, ttl: "15m", code: "123 456" })).status()).toBe(200);
    expect((await post({ name: marker, request: "0a1b2c3d", shown: SHOWN, code: "123456" })).status()).toBe(200);
    const log = fs.readFileSync(STUB_LOG, "utf8").split("\n").filter((l) => l.includes(marker));
    expect(log).toEqual([
      `approve ${marker} --ttl 15m --code 123456`,
      `approve ${marker} --request 0a1b2c3d --shown ${SHOWN} --code 123456`,
    ]);
    expect((await post({ name: marker, ttl: "15m", code: "--help" })).status()).toBe(400);
    expect((await post({ name: marker, request: "--once" })).status()).toBe(400);
    expect((await post({ name: marker, request: "0a1b2c3d", code: "123456" })).status()).toBe(400);
    expect((await post({ name: marker })).status()).toBe(400);
  });

  test("an ungated reference can be gated from the drawer", async ({ page }) => {
    const { posts } = await mockApi(page);
    await page.goto("/?q=stripe-live");
    await page.locator(".drawer").getByRole("button", { name: "Require approval" }).click();
    await expect.poll(() => posts.find((p) => p.url === "gate")?.body).toEqual({ name: "stripe-live", on: true });
  });

  test("the Requests tab lists requests, pending approvals and dropped values", async ({ page }) => {
    const { posts } = await mockApi(page);
    await page.goto("/?tab=requests");
    const view = page.getByTestId("requests-view");
    await expect(view.getByTestId("request-vercel-token")).toBeVisible();
    await expect(view.getByTestId("approval-free-reign-card-1")).toBeVisible();
    await expect(view.getByTestId("approval-free-reign-card-2")).toHaveCount(0);
    await expect(view.getByTestId("dropped-old-key")).toBeVisible();
    await expect(page.getByRole("button", { name: /Requests/ })).toContainText("2");

    await view.getByTestId("dropped-old-key").getByRole("button", { name: "Enable" }).click();
    await expect.poll(() => posts.find((p) => p.url === "state")?.body).toEqual({ name: "old-key", state: "enabled" });

    await view.getByTestId("approval-free-reign-card-1").getByRole("button", { name: "Approve" }).click();
    await expect.poll(() => posts.find((p) => p.url === "approve")?.body).toMatchObject({ name: "free-reign-card-1" });
  });

  test("the fill form survives a stray click, keeps ?fulfill=, and enables on save", async ({ page }) => {
    const { posts } = await mockApi(page);
    await page.goto("/?tab=requests");
    await page.getByTestId("request-vercel-token").getByRole("button", { name: /Fill/ }).click();
    const form = page.getByTestId("add-secret-form");
    await expect(form).toBeVisible();
    await expect(page).toHaveURL(/[?&]fulfill=vercel-token/);

    // a click on the backdrop, outside the form, must not close it
    await page.mouse.click(5, 5);
    await expect(form).toBeVisible();

    await form.locator('input[type="password"], textarea').first().fill("not-a-real-value");
    await form.getByRole("button", { name: /save|store|drop|fill/i }).last().click();
    await expect.poll(() => posts.find((p) => p.url === "drop")?.body?.name).toBe("vercel-token");
    await expect.poll(() => posts.find((p) => p.url === "state")?.body).toEqual({ name: "vercel-token", state: "enabled" });
    await expect(form).toHaveCount(0);
    await expect(page).not.toHaveURL(/[?&]fulfill=/);
  });

  test("narrow window: the fill form fits the viewport", async ({ page }) => {
    await page.setViewportSize({ width: 380, height: 700 });
    await mockApi(page);
    await page.goto("/?fulfill=vercel-token");
    const form = page.getByTestId("add-secret-form");
    await expect(form).toBeVisible();
    const box = await form.boundingBox();
    expect(box && box.width).toBeLessThanOrEqual(380);
    expect(box && box.x).toBeGreaterThanOrEqual(0);
  });
});
