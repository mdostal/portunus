import { NextRequest, NextResponse } from "next/server";
import { NONCE_PATTERN, dashboardProof } from "@/lib/dashboard-proof";
import { cleanError, runPortunus } from "@/lib/portunus";
import { ANY_REQUEST_ID_PATTERN, CODE_PATTERN, SHOWN_PATTERN } from "@/app/scope";
import type { RequestDetails } from "@/app/types";

// One approval or access request (GH #345): `portunus requests show <id>
// --json`. Metadata only, never a value. Portunus itself also asks this route
// whether the dashboard can show a request before a prompt links to it. It then
// sends a nonce, and `proof` in the answer shows that this is the dashboard of
// that vault (lib/dashboard-proof.ts).
async function show(id: string): Promise<{ data?: RequestDetails; error?: string }> {
  const result = await runPortunus(["requests", "show", id, "--json"]);
  if (result.code !== 0) return { error: cleanError(result.stderr, "no request with that id") };
  try {
    const data = JSON.parse(result.stdout) as RequestDetails;
    return data?.view?.id === id ? { data } : { error: "no request with that id" };
  } catch {
    return { error: "portunus did not return a request; is it up to date?" };
  }
}

const bad = (status: number, error: string) => NextResponse.json({ error }, { status });

export async function GET(req: NextRequest) {
  const id = (req.nextUrl.searchParams.get("id") || "").trim();
  if (!ANY_REQUEST_ID_PATTERN.test(id)) return bad(400, "id is not a request id");
  const { data, error } = await show(id);
  if (!data) return bad(404, error || "no request with that id");
  const nonce = req.nextUrl.searchParams.get("nonce") || "";
  return NextResponse.json(NONCE_PATTERN.test(nonce) ? { ...data, proof: dashboardProof(nonce, id) } : data);
}

// The owner's answer. It passes ui/proxy.ts first, like every write.
//
// Approving runs the same commands a person types (`portunus approve
// --request`, `portunus access decide`) with the authenticator code, which is
// checked there. Those commands allow an approval without a code while no
// authenticator is enrolled, because then a person is at a terminal. A web
// page is not that, so here approving always needs an enrolled authenticator
// and a code. Refusing shares nothing and needs none.
//
// `shown` is view.item_hash of the page the owner was looking at. Portunus
// refuses the approval when the item has changed since then.
//
// A wrong code here counts with the owner's own tries (approval.py, OWNER), as
// does /api/approve: the owner types it, and ui/proxy.ts wants the write
// credential, which agents are not given. If the operator turned that check
// off, any local process can use up the owner's tries through this route.
export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({}));
  const id = String(body.id ?? "").trim();
  const code = String(body.code ?? "").replace(/\s+/g, "");
  if (!ANY_REQUEST_ID_PATTERN.test(id)) return bad(400, "id is not a request id");
  if (body.answer !== "approve" && body.answer !== "refuse") {
    return bad(400, "answer must be approve or refuse");
  }
  let args = ["requests", "refuse", id];
  if (body.answer === "approve") {
    const shown = String(body.shown ?? "");
    if (!SHOWN_PATTERN.test(shown)) return bad(400, "reload the page: it does not say which item it showed");
    if (!CODE_PATTERN.test(code)) return bad(400, "type the 6 digits from your authenticator");
    const { data, error } = await show(id);
    if (!data) return bad(404, error || "no request with that id");
    if (!data.factor_enrolled) {
      return bad(409, `approve this one in your own terminal: ${data.approve_command}`);
    }
    args = data.view.kind === "access"
      ? ["access", "decide", id, "grant", "--shown", shown, "--code", code]
      : ["approve", "--request", id, "--shown", shown, "--code", code];
  }
  const result = await runPortunus(args);
  if (result.code !== 0) return bad(422, cleanError(result.stderr, `${body.answer} failed`));
  return NextResponse.json({ ok: true, message: result.stdout.trim() });
}
