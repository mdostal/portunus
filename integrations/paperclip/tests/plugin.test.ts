import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestHarness } from "@paperclipai/plugin-sdk/testing";
import { pluginManifestV1Schema } from "@paperclipai/shared";
import manifest, { APP_SLUG, RUN_TOOL, SEARCH_TOOL } from "../src/manifest.js";
import plugin from "../src/worker.js";
import { MAX_OUTPUT_CHARS, checkArgv, parsePrograms, runWithKey } from "../src/portunus.js";

const SECRET = "pc-test-value/9f3a+do-not-leak=";
const HERE = resolve(import.meta.dirname, "..");
const REPO = resolve(HERE, "../..");

// The portunus command under test: PORTUNUS_BIN, else the repo's own venv.
const PORTUNUS = process.env.PORTUNUS_BIN ?? join(REPO, ".venv/bin/portunus");

let home: string;

beforeAll(() => {
  home = mkdtempSync(join(tmpdir(), "portunus-paperclip-"));
  process.env.PORTUNUS_HOME = home;
  process.env.PORTUNUS_BACKEND = "mock";
  process.env.PORTUNUS_MOCK_SM_WEATHER = SECRET;
  execFileSync(PORTUNUS, ["reg", "add", "weather-key", "sm-weather", "--provider", "weather",
    "--description", "weather api key"], { stdio: "ignore" });
  execFileSync(PORTUNUS, ["state", "weather-key", "enabled"], { stdio: "ignore" });
});

afterAll(() => rmSync(home, { recursive: true, force: true }));

async function harness(allowedPrograms: string[] = ["node"]) {
  const h = createTestHarness({ manifest, config: { portunusPath: PORTUNUS } });
  await plugin.definition.setup(h.ctx);
  const call = (tool: string, params: unknown) =>
    h.executeConnectorTool(APP_SLUG, tool, params, { settings: { allowedPrograms: allowedPrograms.join(", ") } });
  return { h, call };
}

const echo = (...extra: string[]) => [
  "node", "-e",
  "const v=process.argv[1]; console.log(v===process.env.X ? 'same' : 'got-it'); console.log(v); console.error(v)",
  ...extra,
];

describe("manifest", () => {
  it("passes Paperclip's own manifest schema", () => {
    expect(() => pluginManifestV1Schema.parse(manifest)).not.toThrow();
  });
});

describe(SEARCH_TOOL, () => {
  it("finds a key by plain words and returns no value", async () => {
    const { call } = await harness();
    const res = await call(SEARCH_TOOL, { query: "weather" });
    expect(res.error).toBeUndefined();
    expect(res.content).toContain("weather-key");
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it("treats a query that starts with a dash as a query", async () => {
    const { call } = await harness();
    const res = await call(SEARCH_TOOL, { query: "--help" });
    expect(res.error).toBeUndefined();
    expect(JSON.parse(res.content!)).toEqual([]);
  });
});

describe(RUN_TOOL, () => {
  it("injects the key into the command and redacts it from the output", async () => {
    const { call } = await harness();
    const res = await call(RUN_TOOL, { argv: echo("{{secret:weather-key}}") });
    expect(res.error).toBeUndefined();
    const out = JSON.parse(res.content!);
    expect(out.stdout).toBe("got-it\n[redacted:weather-key]\n");
    expect(out.stderr).toBe("[redacted:weather-key]\n");
    expect(out.returncode).toBe(0);
    expect(out.redacted).toBe(2);
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it("refuses a program that is not allowed", async () => {
    const { call } = await harness(["curl"]);
    const res = await call(RUN_TOOL, { argv: echo("{{secret:weather-key}}") });
    expect(res.error).toMatch(/node is not allowed here/);
  });

  it("returns Portunus's refusal for an unknown key, without a value", async () => {
    const { call } = await harness();
    const res = await call(RUN_TOOL, { argv: ["node", "-e", "1", "{{secret:nope}}"] });
    expect(res.error).toBe("unknown reference {{secret:nope}}");
  });

  it("returns Portunus's refusal for a key that is not enabled", async () => {
    execFileSync(PORTUNUS, ["reg", "add", "off-key", "sm-weather"], { stdio: "ignore" });
    execFileSync(PORTUNUS, ["state", "off-key", "dropped"], { stdio: "ignore" });
    const { call } = await harness();
    const res = await call(RUN_TOOL, { argv: ["node", "-e", "1", "{{secret:off-key}}"] });
    expect(res.error).toBeTruthy();
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it("writes no copy of the value into the plug-in's logs or Portunus's files", async () => {
    const { h, call } = await harness();
    await call(RUN_TOOL, { argv: echo("{{secret:weather-key}}") });
    expect(JSON.stringify(h.logs)).not.toContain(SECRET);
    expect(JSON.stringify(h.activity)).not.toContain(SECRET);
    const walk = (dir: string): string[] => readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? walk(p) : [p];
    });
    for (const file of walk(home)) expect(readFileSync(file).includes(SECRET)).toBe(false);
  });
});

describe("checkArgv", () => {
  it.each([
    [[], /non-empty/],
    [["{{secret:weather-key}}"], /cannot be a key/],
    [["/usr/bin/curl", "x"], /by name, not path/],
    [["curl", 3], /list of strings/],
  ])("refuses %j", (argv, msg) => {
    expect(checkArgv(argv, ["curl"])).toMatch(msg);
  });

  it("reads the comma-separated setting", () => {
    expect(parsePrograms(" curl, node ,")).toEqual(["curl", "node"]);
    expect(parsePrograms(["curl"])).toEqual([]);
  });

  it("allows a listed program", () => {
    expect(checkArgv(["curl", "-s", "{{secret:k}}"], ["curl"])).toBeNull();
  });
});

describe("runWithKey", () => {
  it("cuts long output after Portunus redacted it", async () => {
    const big = "x".repeat(MAX_OUTPUT_CHARS + 10);
    const fake = async () => ({ code: 0, stdout: JSON.stringify({ stdout: big, stderr: "", returncode: 0, redacted: 0 }) });
    const out = await runWithKey({ portunusPath: "portunus", agentId: "a" }, ["curl"], 5, fake);
    expect(out.stdout.length).toBe(MAX_OUTPUT_CHARS);
    expect(out.truncated).toBe(true);
  });

  it("marks the caller as an agent", async () => {
    let seen: NodeJS.ProcessEnv = {};
    const fake = async (_c: string, _a: string[], env: NodeJS.ProcessEnv) => {
      seen = env;
      return { code: 0, stdout: JSON.stringify({ stdout: "", stderr: "", returncode: 0, redacted: 0 }) };
    };
    await runWithKey({ portunusPath: "portunus", agentId: "agent-1" }, ["curl"], 5, fake);
    expect(seen.PORTUNUS_AGENT).toBe("paperclip-agent:agent-1");
  });
});

describe("public package", () => {
  // The package carries no personal account names, emails or host names.
  it("names no person, account or host", () => {
    const files = [
      "package.json",
      "README.md",
      ...readdirSync(join(HERE, "src")).map((f) => `src/${f}`),
      ...readdirSync(join(HERE, "e2e")).filter((f) => !f.startsWith(".")).map((f) => `e2e/${f}`),
    ];
    const text = files.map((f) => readFileSync(join(HERE, f), "utf8")).join("\n");
    expect(text).not.toMatch(/mdostal|dostal|@gmail|@[a-z0-9-]+\.(com|net|org)\b|\.lan\b|\bhive\b/i);
  });
});

