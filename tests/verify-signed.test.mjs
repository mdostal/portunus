import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { verifySignedRelease } from "../scripts/verify-signed.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const payload = Buffer.from("payload");
const manifest = {
  schema: "pantheon.release/v1",
  product: "mdostal/portunus",
  version: "0.36.0",
  kind: "easy",
  commit: "abcdef1",
  summary: "Signed check",
  changes: [],
  breaks: [],
  min_from: "0.35.0",
  data_reversible: true,
  checks: { gate: "passed", steps: ["release-guard"] },
  breaking_versions: [],
  files: [{ name: "app", size: payload.length, sha256: createHash("sha256").update(payload).digest("hex") }],
};
const body = Buffer.from(JSON.stringify(manifest));
const sig = sign(null, body, privateKey).toString("base64");

function files(app = payload) {
  return async (name) => {
    if (name === "release.json") return body;
    if (name === "release.json.sig") return Buffer.from(sig);
    if (name === "app") return app;
    throw new Error(name);
  };
}

test("verify-signed.mjs loads and accepts a signed release", async () => {
  const checked = await verifySignedRelease({
    tag: "0.36.0",
    key: publicKey,
    product: "mdostal/portunus",
    get: files(),
  });
  assert.equal(checked.version, "0.36.0");
});

test("verify-signed.mjs refuses a file the signature does not cover", async () => {
  await assert.rejects(() =>
    verifySignedRelease({
      tag: "0.36.0",
      key: publicKey,
      product: "mdostal/portunus",
      get: files(Buffer.from("tampered")),
    }),
  );
});
