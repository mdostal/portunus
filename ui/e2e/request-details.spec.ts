import fs from "node:fs";
import { test, expect, type Page } from "@playwright/test";
import { STUB_LOG, WRITE_TOKEN } from "../playwright.config";

// GH #345: the page an approval prompt links to. The page is tested with a
// mocked API; the route is tested against the stub CLI's log.

const NOW = Math.floor(Date.now() / 1000);
const line = (text: string, source = "portunus", url?: string) => ({ text, source, ...(url ? { url } : {}) });

export const DETAILS = {
  view: {
    id: "3f2a91c0", kind: "approval", status: "pending", name: "visa-work",
    question: "Use your Visa ending 4242?",
    facts: { test_vault: "", created_at: NOW - 60, expires_at: NOW + 14 * 60 },
    claims: { requester: "auriga-build", reason: "Renew the Pro plan before it lapses tonight" },
    rows: [
      { label: "What", lines: [line("Visa ••••4242, Firefly business"), line('stored as visa-work: "Business card", used for "hosting bills"')] },
      { label: "For", lines: [line('"Vercel", "$20.00"', "caller")] },
      { label: "Why", lines: [line('"Renew the Pro plan before it lapses tonight"', "caller")] },
      { label: "If not", lines: [line('"the site drops to the free plan"', "caller")] },
      { label: "Who", lines: [line('"auriga-build" (name not verified)', "caller"), line("claude, in /pantheon/code/auriga")] },
      { label: "Access", lines: [line("read once, within 10 minutes of your answer")] },
      { label: "Source", lines: [
        line("github.com (https://github.com/example/auriga/issues/88)", "caller", "https://github.com/example/auriga/issues/88"),
        line("evil", "caller", "javascript:alert(1)"),
      ] },
      { label: "Request", lines: [line("3f2a91c0")] },
    ],
  },
  waiting: true, approver: "", decided_at: 0, factor_enrolled: true, factor_error: "",
  authenticator_entry: "mat@dragon",
  approve_command: "portunus approve visa-work --request 3f2a91c0",
  refuse_command: "portunus requests refuse 3f2a91c0",
  earlier: [{ id: "77c1d2e3f4a5", name: "gh-login", status: "granted", reason: "Renew the deploy key", created_at: NOW - 86400 }],
  earlier_count: 1,
  audit: [{ seq: 41, ts: NOW, actor: "auriga-build", action: "approval_request", result: "requested:3f2a91c0 requester:auriga-build" }],
};

async function mock(page: Page, details: unknown = DETAILS) {
  const posts: unknown[] = [];
  const json = (body: unknown, status = 200) => ({ status, contentType: "application/json", body: JSON.stringify(body) });
  await page.route("**/api/**", (r) => r.fulfill(json({})));
  await page.route("**/api/vault-status", (r) => r.fulfill(json({ initialized: true })));
  await page.route("**/api/registry**", (r) => r.fulfill(json([])));
  await page.route("**/api/approvals**", (r) => r.fulfill(json([])));
  await page.route("**/api/request**", (r) => {
    if (r.request().method() === "POST") {
      posts.push(r.request().postDataJSON());
      return r.fulfill(json({ ok: true, message: "ok" }));
    }
    return details ? r.fulfill(json(details)) : r.fulfill(json({ error: "no request with that id in this vault" }, 404));
  });
  return posts;
}

test.describe("request details page (GH #345)", () => {
  test("shows the same rows as the prompt, the history and the audit entries", async ({ page }) => {
    await mock(page);
    await page.goto("/?request=3f2a91c0");
    const details = page.getByTestId("request-details");
    await expect(details.getByRole("heading", { level: 2 })).toHaveText("Use your Visa ending 4242?");
    for (const row of DETAILS.view.rows) {
      for (const l of row.lines) await expect(details).toContainText(l.text);
    }
    await expect(details).toContainText("77c1d2e3f4a5");
    await expect(details).toContainText("requested:3f2a91c0");
    const links = details.locator("dl a");
    await expect(links).toHaveCount(1);
    await expect(links).toHaveAttribute("href", "https://github.com/example/auriga/issues/88");
    await expect(links).toHaveAttribute("rel", /noopener/);
  });

  test("approving needs the code; refusing does not", async ({ page }) => {
    const posts = await mock(page);
    await page.goto("/?request=3f2a91c0");
    const approve = page.getByRole("button", { name: "Approve", exact: true });
    await expect(approve).toBeDisabled();
    await expect(page.getByTestId("request-details")).toContainText('Portunus: mat@dragon');
    await page.getByLabel("authenticator code").fill("123 456");
    await approve.click();
    await expect.poll(() => posts[0]).toEqual({ id: "3f2a91c0", answer: "approve", code: "123456" });
    await page.getByRole("button", { name: "Refuse", exact: true }).click();
    await expect.poll(() => posts[1]).toEqual({ id: "3f2a91c0", answer: "refuse" });
  });

  test("without an authenticator the page can only refuse and names the command", async ({ page }) => {
    await mock(page, { ...DETAILS, factor_enrolled: false });
    await page.goto("/?request=3f2a91c0");
    await expect(page.getByRole("button", { name: "Refuse", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
    await expect(page.getByTestId("request-details")).toContainText(DETAILS.approve_command);
  });

  test("an answered request offers no buttons, and leaving clears the link", async ({ page }) => {
    await mock(page, { ...DETAILS, waiting: false, approver: "mat", decided_at: NOW, view: { ...DETAILS.view, status: "denied" } });
    await page.goto("/?request=3f2a91c0");
    await expect(page.getByTestId("request-details")).toContainText("Refused");
    await expect(page.getByRole("button", { name: "Refuse", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Back to requests" }).click();
    await expect(page.getByTestId("requests-view")).toBeVisible();
    await expect(page).toHaveURL(/\?tab=requests$/);
  });

  test("an unknown id says so", async ({ page }) => {
    await mock(page, null);
    await page.goto("/?request=ffffffff");
    await expect(page.getByTestId("request-details-error")).toContainText("no request with that id");
  });

  test("the route runs the same commands a person types, and only with a code", async ({ request }) => {
    const headers = { "X-Portunus-Write-Token": WRITE_TOKEN };
    const post = (data: unknown, h: Record<string, string> = headers) => request.post("/api/request", { data, headers: h });
    const ran = (id: string) => fs.readFileSync(STUB_LOG, "utf8").split("\n").filter((l) => l.includes(id));
    const hex = Date.now().toString(16).slice(-7);
    const [approval, noFactor, gone] = [`${hex}1`, `${hex}3`, `${hex}f`];
    const access = `0000${hex}2`;

    expect((await post({ id: approval, answer: "approve", code: "123 456" })).status()).toBe(200);
    expect((await post({ id: access, answer: "approve", code: "123456" })).status()).toBe(200);
    expect((await post({ id: approval, answer: "refuse" })).status()).toBe(200);
    expect(ran(approval)).toEqual([
      `requests show ${approval} --json`,
      `approve --request ${approval} --code 123456 -- visa-work`,
      `requests refuse ${approval}`,
    ]);
    expect(ran(access)[1]).toBe(`access decide ${access} grant --code 123456`);

    const refused = await post({ id: noFactor, answer: "approve", code: "123456" });
    expect(refused.status()).toBe(409);
    expect((await refused.json()).error).toContain("portunus approve visa-work");
    expect(ran(noFactor)).toEqual([`requests show ${noFactor} --json`]);

    const wrong = await post({ id: approval, answer: "approve", code: "999999" });
    expect(wrong.status()).toBe(422);
    expect((await wrong.json()).error).toBe("refused: the code did not match");

    expect((await post({ id: approval, answer: "approve" })).status()).toBe(400);
    expect((await post({ id: "--help", answer: "refuse" })).status()).toBe(400);
    expect((await post({ id: approval, answer: "grant" })).status()).toBe(400);
    expect((await post({ id: approval, answer: "refuse" }, {})).status()).toBe(401);
    expect((await request.get(`/api/request?id=${gone}`)).status()).toBe(404);
    expect((await request.get("/api/request?id=../x")).status()).toBe(400);
    expect((await (await request.get(`/api/request?id=${access}`)).json()).view.id).toBe(access);
  });
});
