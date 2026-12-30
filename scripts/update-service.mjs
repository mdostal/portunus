import { createPublicKey } from "node:crypto";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function run(script, args, env) {
  return new Promise((resolve) => {
    const child = spawn(join(root, script), args, {
      cwd: root,
      env: { ...process.env, ...env },
      stdio: ["ignore", "ignore", "ignore"],
    });
    child.on("error", () => resolve(1));
    child.on("close", (code) => resolve(code ?? 1));
  });
}

export function portunusService(home, env = {}) {
  const config = JSON.parse(readFileSync(join(root, "update.config.json"), "utf8"));
  const hookEnv = { ...env, PORTUNUS_HOME: home };
  return {
    home,
    product: config.product,
    address: config.release.address,
    key: createPublicKey(readFileSync(join(root, config.key))),
    async busy() {
      return (await run(config.busy, [], hookEnv)) !== 0;
    },
    async health() {
      return (await run(config.health, [], hookEnv)) === 0;
    },
    async snapshot(directory) {
      if ((await run(config.snapshot, [directory], hookEnv)) !== 0) throw new Error("snapshot failed");
    },
    async verifySnapshot(directory) {
      const token = readFileSync(join(directory, "token"), "utf8").trim();
      const data = readFileSync(join(directory, "update-data.json"), "utf8");
      return token.length > 0 && data.includes("{");
    },
    async restore(directory) {
      if ((await run(config.restore, [directory], hookEnv)) !== 0) throw new Error("restore failed");
    },
    async build(directory) {
      const { writeFileSync } = await import("node:fs");
      writeFileSync(join(directory, "built"), "ok");
    },
    async stop() {},
    async start() {},
    async migrate() {},
  };
}
