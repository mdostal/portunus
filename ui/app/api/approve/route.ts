import { NextRequest, NextResponse } from "next/server";
import { cleanError, runPortunus } from "@/lib/portunus";
import { CODE_PATTERN, REQUEST_ID_PATTERN, SHOWN_PATTERN, TTL_PATTERN } from "@/app/scope";

// Grant a time-boxed approval for a gated reference (GH #257): `portunus
// approve <name> --ttl <ttl>`. A tick count ("3") or a wall-clock duration
// ("30m", "2h", "1d"), validated here before it reaches argv.
//
// Since GH #251 `portunus approve` itself refuses when it runs inside an
// agent, and asks for an authenticator code once a factor is enrolled. The
// code goes through as `--code`: stdin is not a terminal here, and a TOTP
// code is single-use and dead within a minute, unlike a secret value. With
// `request`, the approval is the agent's pending request: one resolve, by
// that requester, in a fixed window -- the CLI ignores --ttl then. `shown` is
// the item_hash the page had, so a changed item is not approved.
export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({}));
  const name = String(body.name || "").trim();
  const ttl = String(body.ttl ?? "").trim().toLowerCase();
  const code = String(body.code ?? "").replace(/\s+/g, "");
  const request = String(body.request ?? "").trim();
  const shown = String(body.shown ?? "");
  if (!name || name.startsWith("-")) {
    return NextResponse.json({ error: "name is required" }, { status: 400 });
  }
  if (code && !CODE_PATTERN.test(code)) {
    return NextResponse.json({ error: "code must be the 6 digits from your authenticator" }, { status: 400 });
  }
  if (request && !REQUEST_ID_PATTERN.test(request)) {
    return NextResponse.json({ error: "request is not a request id" }, { status: 400 });
  }
  if (request && !SHOWN_PATTERN.test(shown)) {
    return NextResponse.json({ error: "reload the page: it does not say which item it showed" }, { status: 400 });
  }
  if (!request && !TTL_PATTERN.test(ttl)) {
    return NextResponse.json(
      { error: "ttl must be a tick count (3) or a duration (90s, 30m, 2h, 1d)" },
      { status: 400 },
    );
  }
  const args = ["approve", name];
  if (request) args.push("--request", request, "--shown", shown);
  else args.push("--ttl", ttl);
  if (code) args.push("--code", code);
  const result = await runPortunus(args);
  if (result.code !== 0) {
    return NextResponse.json({ error: cleanError(result.stderr, "approve failed") }, { status: 422 });
  }
  return NextResponse.json({ ok: true, message: result.stdout.trim() });
}
