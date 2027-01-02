// A Paperclip "process" agent: uses its run's own credentials to call the Portunus
// connector through Paperclip's tool gateway, then reports on its task.
let api = process.env.PAPERCLIP_API_URL.replace(/\/$/, "");
if (!api.endsWith("/api")) api += "/api";
const key = process.env.PAPERCLIP_API_KEY;
const runId = process.env.PAPERCLIP_RUN_ID;
const taskId = process.env.PAPERCLIP_TASK_ID || process.env.PAPERCLIP_ISSUE_ID;
console.log("paperclip env names:", Object.keys(process.env).filter((k) => k.startsWith("PAPERCLIP_")).sort().join(" "));
const h = { "content-type": "application/json", authorization: `Bearer ${key}`, "x-paperclip-run-id": runId };
const post = async (path, body, headers = h) => {
  const r = await fetch(api + path, { method: "POST", headers, body: JSON.stringify(body) });
  const t = await r.text(); console.log(`POST ${path} -> ${r.status}`); return JSON.parse(t || "{}");
};
console.log("env:", { api: Boolean(api), key: Boolean(key), runId, taskId });
const s = await post("/tool-gateway/sessions", { runId, issueId: taskId ?? null });
if (!s.token) { console.log("session failed", JSON.stringify(s)); process.exit(1); }
const gh = { ...h, "x-paperclip-tool-gateway-token": s.token };
const listed = await (await fetch(api + "/tool-gateway/tools", { headers: gh })).json();
const tools = Array.isArray(listed) ? listed : (listed.tools ?? []);
if (!tools.length) console.log("tools response:", JSON.stringify(listed).slice(0, 600));
const pick = (n) => tools.find((t) => (t.upstreamToolName ?? t.name) === n)?.name;
console.log("tools:", tools.map((t) => t.name));
const found = await post("/tool-gateway/tools/call", { tool: pick("search_keys"), parameters: { query: "weather api" } }, gh);
console.log("search_keys result:", JSON.stringify(found));
const name = JSON.stringify(found).match(/e2e-echo-api/)?.[0] ?? "e2e-echo-api";
const ran = await post("/tool-gateway/tools/call", { tool: pick("run_with_key"),
  parameters: { argv: ["curl", "-s", "-H", `Authorization: Bearer {{secret:${name}}}`, "http://127.0.0.1:3198/"] } }, gh);
console.log("run_with_key result:", JSON.stringify(ran));
const inbox = taskId ? null : await (await fetch(api + "/agents/me/inbox-lite", { headers: h })).json();
const issueId = taskId ?? (Array.isArray(inbox) ? inbox : (inbox.issues ?? inbox.items ?? []))[0]?.id;
console.log("issue:", issueId);
if (issueId) {
  await post(`/issues/${issueId}/comments`, { body: "Weather API response via Portunus:\n\n```\n" + JSON.stringify(ran, null, 2) + "\n```" });
  await fetch(api + `/issues/${issueId}`, { method: "PATCH", headers: h, body: JSON.stringify({ status: "done" }) }).then((r) => console.log("PATCH issue ->", r.status));
}
