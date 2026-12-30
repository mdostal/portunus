import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createUpdater, markShown, readStatus, setUpdates } from "@mdostal/updater";
import { portunusService } from "../scripts/update-service.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");

function release(kind) {
  const bytes = Buffer.from("payload");
  const manifest = {
    schema: "pantheon.release/v1",
    product: "mdostal/portunus",
    version: "0.36.0",
    kind,
    commit: "abcdef1",
    summary: "Contract update",
    changes: ["Adopt shared updater"],
    breaks:
      kind === "breaking"
        ? [{ area: "config", what: "updates", plain: "This will break custom update settings." }]
        : [],
    min_from: "0.35.0",
    data_reversible: kind !== "breaking",
    checks: { gate: "passed", steps: ["release-guard"] },
    breaking_versions: kind === "breaking" ? ["0.36.0"] : [],
    files: [{ name: "app", size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") }],
  };
  const body = Buffer.from(JSON.stringify(manifest));
  const sig = sign(null, body, privateKey).toString("base64");
  return { manifest, body, sig, bytes };
}

function homeFor(t) {
  const home = mkdtempSync(join(tmpdir(), "portunus-upd-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, "old"));
  writeFileSync(join(home, "old", "VERSION"), "0.35.0");
  symlinkSync("old", join(home, "current"));
  writeFileSync(join(home, "update-data.json"), '{"keep":true}\n');
  return home;
}

function service(home, pack, env = {}) {
  const base = portunusService(home, env);
  return {
    ...base,
    key: publicKey,
    address: "https://github.com/mdostal/portunus/releases/latest/download/",
    async get(url) {
      if (url.endsWith("/release.json")) return new Response(pack.body);
      if (url.endsWith("/release.json.sig")) return new Response(pack.sig);
      if (url.endsWith("/app")) return new Response(pack.bytes);
      return new Response("no", { status: 404 });
    },
  };
}

test("easy update while idle installs and leaves a notice", async (t) => {
  const home = homeFor(t);
  const pack = release("easy");
  const updater = createUpdater(service(home, pack));
  const tick = await updater.tick();
  assert.equal(tick.state, "ok");
  assert.equal(tick.status.installed, "0.36.0");
  assert.equal(tick.status.last_result.how, "auto");
  assert.equal(tick.status.notice.shown, false);
  assert.equal(tick.status.notice.summary, "Contract update");
  await markShown(home, "0.36.0");
  assert.equal(readStatus(home).notice.shown, true);
});

test("breaking update waits for confirmation and a verified snapshot", async (t) => {
  const home = homeFor(t);
  const pack = release("breaking");
  const updater = createUpdater(service(home, pack));
  const offer = await updater.tick();
  assert.equal(offer.state, "offered");
  assert.match(offer.offer.breaks[0].plain, /break/);
  const done = await updater.tick(offer.confirmation);
  assert.equal(done.state, "ok");
  assert.equal(done.status.last_result.how, "confirmed");
  assert.equal(done.status.restore_point.version, "0.35.0");
});

test("failed health check rolls back", async (t) => {
  const home = homeFor(t);
  const pack = release("easy");
  const updater = createUpdater(service(home, pack, { PORTUNUS_UPDATE_HEALTH_FAIL: "1" }));
  const tick = await updater.tick();
  assert.equal(tick.state, "rolled_back");
  assert.equal(tick.status.installed, "0.35.0");
  assert.equal(tick.status.last_result.outcome, "rolled_back");
});

test("off switch makes no request and installs nothing", async (t) => {
  const home = homeFor(t);
  setUpdates(home, false);
  let calls = 0;
  const updater = createUpdater({
    ...service(home, release("easy")),
    async get() {
      calls += 1;
      return new Response("no", { status: 500 });
    },
  });
  const tick = await updater.tick();
  assert.equal(tick.state, "off");
  assert.equal(calls, 0);
  assert.equal(readStatus(home).updates, "off");
});

test("a bad signature is refused before install", async (t) => {
  const home = homeFor(t);
  const pack = release("easy");
  const updater = createUpdater({
    ...service(home, pack),
    async get(url) {
      if (url.endsWith("/release.json.sig")) return new Response("AAAA");
      return service(home, pack).get(url);
    },
  });
  await assert.rejects(() => updater.tick());
  assert.equal(readStatus(home).installed, "0.35.0");
});
