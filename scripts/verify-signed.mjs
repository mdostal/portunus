import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkFile, verifyManifest } from "@mdostal/updater";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

export async function verifySignedRelease({ tag, key, product, get }) {
  const bytes = await get("release.json");
  const sig = (await get("release.json.sig")).toString("utf8");
  const manifest = verifyManifest(bytes, sig, key, product);
  if (manifest.version !== tag) throw new Error("tag does not match signed version");
  for (const file of manifest.files) {
    checkFile(manifest, file.name, await get(file.name));
  }
  return manifest;
}

const invoked = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (invoked) {
  const config = JSON.parse(readFileSync(join(root, "update.config.json"), "utf8"));
  const key = createPublicKey(readFileSync(join(root, config.key)));
  const tag = (process.argv[2] || "").replace(/^v/, "");
  const base = new URL(config.release.address);
  const get = async (name) => {
    const res = await fetch(new URL(name, base), { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`fetch ${name} ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  };
  await verifySignedRelease({ tag, key, product: config.product, get });
}
