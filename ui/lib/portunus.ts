import { spawn } from "node:child_process";
import { tmpdir } from "node:os";

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface PortunusReference {
  name: string;
  sm_name: string;
  scope: string;
  kind: string;
  state: string;
  approval: string;
  sm_path: string;
  org: string;
  provider: string;
  project: string;
  env: string;
  tags: Record<string, string>;
  description: string;
  purpose: string;
  injected_as: Record<string, string>;
  group: string;
  related: string[];
  repo: string;
  source_files: string[];
}

export interface AuditEntry {
  seq: number;
  actor: string;
  task: string;
  action: string;
  secret: string;
  result: string;
  prev: string;
  h: string;
}

/**
 * Spawn the `portunus` console script -- the SAME gated binary the CLI
 * uses, never a reimplementation. This is the whole reason the UI has no
 * second privileged path: every write still goes through Broker.
 * check_injectable inside the Python process, exactly as it would from a
 * terminal.
 *
 * Value handling: a secret value, when one is involved (only the drop
 * route ever supplies one), MUST be passed as `stdin` -- never as an argv
 * element. This function never logs, returns, or otherwise surfaces
 * `stdin`'s content; only `args` (which never contains a value) appears in
 * any error this throws.
 */
export function runPortunus(args: string[], stdin?: string, signal?: AbortSignal): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn("portunus", args, {
      // Kills the child when the caller has gone away (PANT-1003), so a
      // request the client already gave up on doesn't keep running.
      signal,
      env: process.env,
      stdio: ["pipe", "pipe", "pipe"],
      // Never inherit this process's own CWD -- when running inside the
      // Tauri desktop app, that's the bundled resources/web directory
      // (the packaged node_modules tree). Python's import system treats
      // CWD as an implicit sys.path entry; a cold filesystem-metadata
      // scan over that massive bundled tree reproducibly hung `portunus`
      // subprocess calls (confirmed live: profiled a hung process stuck
      // in os_listdir with cwd=.../Resources/web, root-caused, and
      // confirmed the hang disappears once cwd is pinned somewhere small
      // and stable instead of wherever the parent process happens to be
      // running from).
      cwd: tmpdir(),
    });

    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });

    child.on("error", (err) => {
      // Aborted via `signal`: the child was killed, and "close" still fires
      // after it exits, so let that resolve.
      if (err.name === "AbortError") return;
      // Process-spawn error only (e.g. ENOENT) -- never touches `stdin`.
      reject(new Error(`failed to spawn portunus ${args.join(" ")}: ${err.message}`));
    });

    child.on("close", (code) => {
      resolve({ code: code ?? -1, stdout, stderr });
    });

    if (stdin !== undefined) {
      child.stdin.write(stdin);
    }
    child.stdin.end();
  });
}

export function tagsToArg(tags: Record<string, string> | string | undefined): string {
  if (!tags) return "";
  if (typeof tags === "string") return tags;
  return Object.entries(tags)
    .filter(([, v]) => v !== "" && v !== undefined && v !== null)
    .map(([k, v]) => `${k}=${v}`)
    .join(",");
}

/** The CLI's last "portunus: ..." message, without that prefix. Anything it
 * printed before the error (a warning, the request being answered) is left out. */
export function cleanError(stderr: string, fallback: string): string {
  const msg = (stderr.trim().split(/^portunus:\s*/im).pop() || "").trim();
  return msg || fallback;
}
