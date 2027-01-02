import { spawn } from "node:child_process";
import { basename } from "node:path";

/** What the agent gets back from a run. Keys are already redacted by Portunus. */
export interface RunResult {
  stdout: string;
  stderr: string;
  returncode: number;
  redacted: number;
  truncated?: boolean;
}

export interface KeyMetadata {
  [field: string]: unknown;
}

export class PortunusError extends Error {}

/** Cap on each of stdout and stderr handed to the agent. */
export const MAX_OUTPUT_CHARS = 64 * 1024;

const PLACEHOLDER = /\{\{secret:[^}]+\}\}/;

export interface Invocation {
  portunusPath: string;
  agentId: string;
}

type Spawner = (cmd: string, args: string[], env: NodeJS.ProcessEnv) => Promise<{ code: number; stdout: string }>;

/**
 * Runs the portunus command. Its stdout is one JSON document and never holds
 * a value: search prints metadata, `resolve --redact` prints scrubbed output.
 * Its stderr is dropped, so nothing Portunus logs reaches the agent.
 */
export const defaultSpawner: Spawner = (cmd, args, env) =>
  new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: ["ignore", "pipe", "ignore"] });
    const chunks: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => chunks.push(c));
    child.on("error", () => reject(new PortunusError(`could not start ${cmd}; is Portunus installed on the Paperclip server?`)));
    child.on("close", (code) => resolve({ code: code ?? 1, stdout: Buffer.concat(chunks).toString("utf8") }));
  });

function agentEnv(agentId: string): NodeJS.ProcessEnv {
  // PORTUNUS_AGENT marks the caller as an agent: Portunus records it as the
  // requester and refuses to let it approve anything.
  return { ...process.env, PORTUNUS_AGENT: `paperclip-agent:${agentId}` };
}

function parse(stdout: string): unknown {
  try {
    return JSON.parse(stdout);
  } catch {
    throw new PortunusError("Portunus returned output that is not JSON; check its version (needs resolve --redact)");
  }
}

export interface SearchInput {
  query: string;
  project?: string;
  provider?: string;
  env?: string;
}

export async function searchKeys(inv: Invocation, input: SearchInput, spawner: Spawner = defaultSpawner): Promise<KeyMetadata[]> {
  if (typeof input.query !== "string") throw new PortunusError("query must be a string");
  const args = ["search", "--json"];
  for (const field of ["project", "provider", "env"] as const) {
    const v = input[field];
    if (typeof v === "string" && v) args.push(`--${field}`, v);
  }
  // After "--" a query that starts with a dash is still the query.
  args.push("--", input.query);
  const { code, stdout } = await spawner(inv.portunusPath, args, agentEnv(inv.agentId));
  if (code !== 0) throw new PortunusError(`portunus search failed (exit ${code})`);
  const out = parse(stdout);
  if (!Array.isArray(out)) throw new PortunusError("portunus search did not return a list");
  return out as KeyMetadata[];
}

/** The connection's comma-separated program list. Anything else allows nothing. */
export function parsePrograms(setting: unknown): string[] {
  if (typeof setting !== "string") return [];
  return setting.split(",").map((p) => p.trim()).filter(Boolean);
}

/** Returns an error message, or null when `argv` may run. */
export function checkArgv(argv: unknown, allowedPrograms: readonly string[]): string | null {
  if (!Array.isArray(argv) || argv.length === 0 || !argv.every((a) => typeof a === "string")) {
    return "argv must be a non-empty list of strings";
  }
  const program = argv[0] as string;
  if (PLACEHOLDER.test(program)) return "the program itself cannot be a key";
  // A bare name only: a path could point at any file that shares the name.
  if (program !== basename(program)) return `give the program by name, not path: ${basename(program)}`;
  if (!allowedPrograms.includes(program)) {
    return `${program} is not allowed here. Allowed: ${allowedPrograms.join(", ") || "(none)"}`;
  }
  return null;
}

function cap(text: string): [string, boolean] {
  return text.length > MAX_OUTPUT_CHARS ? [text.slice(0, MAX_OUTPUT_CHARS), true] : [text, false];
}

export async function runWithKey(
  inv: Invocation,
  argv: string[],
  timeoutSeconds: number,
  spawner: Spawner = defaultSpawner,
): Promise<RunResult> {
  const args = ["resolve", "--redact", "--timeout", String(timeoutSeconds), "--exec", ...argv];
  const { stdout } = await spawner(inv.portunusPath, args, agentEnv(inv.agentId));
  const out = parse(stdout) as Partial<RunResult> & { error?: string };
  if (typeof out.error === "string") throw new PortunusError(out.error);
  if (typeof out.stdout !== "string" || typeof out.stderr !== "string" || typeof out.returncode !== "number") {
    throw new PortunusError("Portunus returned an unexpected result");
  }
  // Truncate after Portunus redacted, so a cut can only split a label, never a key.
  const [so, t1] = cap(out.stdout);
  const [se, t2] = cap(out.stderr);
  return {
    stdout: so,
    stderr: se,
    returncode: out.returncode,
    redacted: out.redacted ?? 0,
    ...(t1 || t2 ? { truncated: true } : {}),
  };
}
