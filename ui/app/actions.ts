// Client-safe write helpers for the gate / approval / state controls
// (GH #257). Each POST goes through ui/proxy.ts like every other write;
// instrumentation-client.ts adds the write credential.
import type { ApprovalStatus } from "./types";

async function postJson(url: string, body: unknown): Promise<string> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `${url} failed (${res.status})`);
  return String(data.message || "ok");
}

/** Turning a gate off needs the authenticator code once one is enrolled. */
export const setGate = (name: string, on: boolean, code = "") =>
  postJson("/api/gate", !on && code ? { name, on, code } : { name, on });
export const approve = (name: string, ttl: string, code = "") =>
  postJson("/api/approve", code ? { name, ttl, code } : { name, ttl });
/** Approve an agent's pending request: one use, by that requester. `shown` is
 * the item_hash of the view on screen, so a changed item is not approved. */
export const approveRequest = (name: string, request: string, shown: string, code = "") =>
  postJson("/api/approve", code ? { name, request, shown, code } : { name, request, shown });
/** Answer a request from its details page. Approving always needs the code. */
export const answerRequest = (id: string, answer: "approve" | "refuse", shown: string, code = "") =>
  postJson("/api/request", answer === "approve" ? { id, answer, shown, code } : { id, answer });
export const setState = (name: string, state: string) => postJson("/api/state", { name, state });

/** The approval durations offered in the UI. Wall-clock first: a human
 * approving from a browser thinks in minutes, not audit ticks. */
export const TTL_CHOICES: { value: string; label: string }[] = [
  { value: "15m", label: "15 minutes" },
  { value: "1h", label: "1 hour" },
  { value: "2h", label: "2 hours" },
  { value: "8h", label: "8 hours" },
  { value: "1d", label: "1 day" },
  { value: "1", label: "next access only" },
  { value: "3", label: "next 3 accesses" },
];

/** "approved · 1h 12m left" / "approved · 2 accesses left" / "" */
export function describeApproval(s: ApprovalStatus | undefined, now = Date.now() / 1000): string {
  if (!s || !s.approved) return "";
  const limits =
    (s.single_use ? ", one use" : "") + (s.approved_for ? `, only for ${s.approved_for}` : "");
  return describeTimeBox(s, now) + limits;
}

function describeTimeBox(s: ApprovalStatus, now: number): string {
  if (s.expires_at !== null) {
    const left = Math.max(0, Math.round(s.expires_at - now));
    const h = Math.floor(left / 3600);
    const m = Math.floor((left % 3600) / 60);
    const until = new Date(s.expires_at * 1000).toLocaleString();
    return `approved until ${until} (${h ? `${h}h ` : ""}${m}m left)`;
  }
  const n = s.ticks_left ?? 0;
  return `approved for ${n} more access${n === 1 ? "" : "es"}`;
}

export async function fetchApprovals(project: string): Promise<Record<string, ApprovalStatus>> {
  const qs = project ? `?project=${encodeURIComponent(project)}` : "";
  const res = await fetch(`/api/approvals${qs}`);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "failed to load approvals");
  const map: Record<string, ApprovalStatus> = {};
  for (const s of data as ApprovalStatus[]) map[s.name] = s;
  return map;
}
