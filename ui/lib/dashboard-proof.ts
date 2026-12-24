import { createHmac, randomBytes } from "node:crypto";
import { closeSync, fstatSync, constants, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

// How an approval prompt finds this dashboard and knows it is the real one
// (GH #345). At start the dashboard writes its address and a secret into
// dashboard.json in the vault's home, readable by this user only. A prompt asks
// GET /api/request?id=&nonce= at that address, and links to it only when the
// answer carries the right HMAC. The secret itself never leaves this process.
// The other side is dashboard() and dashboard_answers() in
// src/portunus/request_view.py.

export const DASHBOARD_FILE = "dashboard.json";
const SECRET = /^[0-9a-f]{64}$/;
export const NONCE_PATTERN = /^[0-9a-f]{16,64}$/;

type Env = Record<string, string | undefined>;
interface Dashboard {
  url: string;
  secret: string;
}

// instrumentation.ts and the routes are separate bundles, so a module variable
// would not be shared between them.
const shared = globalThis as { __portunusDashboard?: Dashboard };

/** The same place as home_path() in src/portunus/paths.py. */
export function vaultHome(env: Env = process.env): string {
  const raw = env.PORTUNUS_HOME || env.DOSTAL_SECRETS_HOME;
  if (!raw) return path.join(homedir(), ".portunus");
  return raw === "~" || raw.startsWith("~/") ? path.join(homedir(), raw.slice(1)) : raw;
}

function savedSecret(file: string): string {
  let fd = -1;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== process.getuid?.() || info.mode & 0o077) return "";
    const { secret } = JSON.parse(readFileSync(fd, "utf8"));
    return SECRET.test(secret) ? secret : "";
  } catch {
    return "";
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

/** Write the file. Does nothing when there is no vault yet, or no known port.
 * Never throws: without the file, prompts name the terminal command instead. */
export function announceDashboard(env: Env = process.env): Dashboard | null {
  const port = Number(env.PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const home = vaultHome(env);
  const file = path.join(home, DASHBOARD_FILE);
  const temp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}`;
  try {
    if (!statSync(home).isDirectory()) return null;
    const mine = { url: `http://127.0.0.1:${port}`, secret: savedSecret(file) || randomBytes(32).toString("hex") };
    writeFileSync(temp, JSON.stringify(mine), { mode: 0o600, flag: "wx" });
    renameSync(temp, file);
    shared.__portunusDashboard = mine;
    return mine;
  } catch {
    rmSync(temp, { force: true });
    return null;
  }
}

/** The answer to a prompt's nonce, or "" when this dashboard has no file. */
export function dashboardProof(nonce: string, id: string): string {
  const mine = shared.__portunusDashboard;
  if (!mine) return "";
  return createHmac("sha256", mine.secret).update(`${mine.url}|${nonce}|${id}`).digest("hex");
}
