import { definePlugin, runWorker } from "@paperclipai/plugin-sdk";
import type { ConnectorToolRunContext, ToolResult } from "@paperclipai/plugin-sdk";
import { APP_SLUG, COMMAND_TIMEOUT_SECONDS, RUN_TOOL, SEARCH_TOOL } from "./manifest.js";
import { PortunusError, checkArgv, parsePrograms, runWithKey, searchKeys, type Invocation, type SearchInput } from "./portunus.js";

async function invocation(
  config: { get(companyId?: string): Promise<Record<string, unknown>> },
  runCtx: ConnectorToolRunContext,
): Promise<Invocation> {
  const cfg = await config.get(runCtx.companyId);
  const path = typeof cfg.portunusPath === "string" && cfg.portunusPath ? cfg.portunusPath : "portunus";
  return { portunusPath: path, agentId: runCtx.agentId };
}

function failure(err: unknown): ToolResult {
  // Only our own messages, which Portunus built from names and states. Any
  // other error could carry a command line, so it is not passed on.
  return { error: err instanceof PortunusError ? err.message : "Portunus call failed" };
}

const plugin = definePlugin({
  async setup(ctx) {
    ctx.connectors.register(APP_SLUG, SEARCH_TOOL, async (params, runCtx) => {
      try {
        const keys = await searchKeys(await invocation(ctx.config, runCtx), params as SearchInput);
        return { content: JSON.stringify(keys), data: { keys } };
      } catch (err) {
        return failure(err);
      }
    });

    ctx.connectors.register(APP_SLUG, RUN_TOOL, async (params, runCtx) => {
      const argv = (params as { argv?: unknown })?.argv;
      const settings = runCtx.connection.settings as { allowedPrograms?: unknown };
      const allowed = parsePrograms(settings?.allowedPrograms);
      const problem = checkArgv(argv, allowed);
      if (problem) return { error: problem };
      try {
        const result = await runWithKey(await invocation(ctx.config, runCtx), argv as string[], COMMAND_TIMEOUT_SECONDS);
        return { content: JSON.stringify(result), data: result };
      } catch (err) {
        return failure(err);
      }
    });
  },

  async onHealth() {
    return { status: "ok" };
  },
});

export default plugin;
runWorker(plugin, import.meta.url);
