import type { PaperclipPluginManifestV1 } from "@paperclipai/plugin-sdk";

export const PLUGIN_ID = "portunus.key-broker";
export const APP_SLUG = "portunus";
export const SEARCH_TOOL = "search_keys";
export const RUN_TOOL = "run_with_key";

/** Seconds Portunus lets the command run. The gateway waits 60 s at most. */
export const COMMAND_TIMEOUT_SECONDS = 50;

const manifest: PaperclipPluginManifestV1 = {
  id: PLUGIN_ID,
  apiVersion: 1,
  version: "0.1.0",
  displayName: "Portunus",
  description:
    "Agents find a key by what it is for and run a command with the key filled in. They never see the key.",
  author: "Portunus contributors",
  categories: ["connector"],
  capabilities: ["connectors.provide"],
  entrypoints: { worker: "./dist/worker.js" },
  instanceConfigSchema: {
    type: "object",
    properties: {
      portunusPath: {
        type: "string",
        title: "Portunus command",
        description: "Path to the portunus command on the Paperclip server. Default: portunus on PATH.",
      },
    },
    additionalProperties: false,
  },
  apps: [
    {
      schemaVersion: 1,
      slug: APP_SLUG,
      name: "Portunus",
      description: "Use a stored key in a command without the agent seeing it.",
      categories: ["developer"],
      branding: { logoUrl: "/brands/apps/api-key-generic.svg" },
      urlPatterns: [],
      methods: [
        {
          key: "local",
          label: "Portunus on this server",
          transport: "plugin",
          auth: "none",
          ownershipModes: ["customer"],
          whenToUse: "Your keys are in Portunus on the machine that runs Paperclip.",
          guidanceMd:
            "Install Portunus on the Paperclip server and store your keys there. " +
            "List the programs agents may run, for example `curl`. " +
            "An agent writes `{{secret:NAME}}` where the key goes; Portunus fills it in and " +
            "removes the key from what the command prints.",
          riskTier: "S2",
          settingsSchema: {
            type: "object",
            properties: {
              allowedPrograms: {
                type: "string",
                title: "Programs agents may run",
                description: "Program names separated by commas, such as curl. Nothing else runs.",
                pattern: "^\\s*[A-Za-z0-9._+-]+(\\s*,\\s*[A-Za-z0-9._+-]+)*\\s*$",
              },
            },
            required: ["allowedPrograms"],
            additionalProperties: false,
          },
          timeoutMs: 60000,
          tools: {
            kind: "static",
            list: [
              {
                name: SEARCH_TOOL,
                displayName: "Find a key",
                description:
                  "Search stored keys by name, provider, project or plain words. Returns names and notes, never a value.",
                risk: "read",
                parametersSchema: {
                  type: "object",
                  properties: {
                    query: { type: "string", description: "Words that describe the key, e.g. 'weather api'." },
                    project: { type: "string" },
                    provider: { type: "string" },
                    env: { type: "string" },
                  },
                  required: ["query"],
                  additionalProperties: false,
                },
              },
              {
                name: RUN_TOOL,
                displayName: "Run a command with a key",
                description:
                  "Run one program with stored keys filled in. Write {{secret:NAME}} in an argument where a key goes, " +
                  "e.g. [\"curl\", \"-H\", \"Authorization: Bearer {{secret:weather-key}}\", \"https://api.example.com\"]. " +
                  "No shell. Returns stdout, stderr and the exit code, with every key replaced by [redacted:NAME].",
                risk: "write",
                parametersSchema: {
                  type: "object",
                  properties: {
                    argv: {
                      type: "array",
                      items: { type: "string" },
                      minItems: 1,
                      description: "The program and its arguments, one string each.",
                    },
                  },
                  required: ["argv"],
                  additionalProperties: false,
                },
              },
            ],
          },
        },
      ],
    },
  ],
};

export default manifest;
