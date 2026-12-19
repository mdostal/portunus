import { NextResponse } from "next/server";
import { cleanError, runPortunus } from "@/lib/portunus";

// Thin shell over `portunus inventory merge --self --json` (PANT-1675): this
// instance plus every manifest in PORTUNUS_INVENTORY_DIR (default
// ~/.portunus/inventory), merged into a credential x instance table.
// Read-only, metadata-only: manifests never carry a value.
export async function GET() {
  const result = await runPortunus(["inventory", "merge", "--self", "--json"]);
  if (result.code !== 0) {
    return NextResponse.json(
      { error: cleanError(result.stderr, "inventory merge failed") },
      { status: 502 },
    );
  }
  return NextResponse.json(JSON.parse(result.stdout || "{}"));
}
