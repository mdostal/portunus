import { readFileSync } from "node:fs";
import { join } from "node:path";
import { NextResponse } from "next/server";

export async function GET() {
  const home = process.env.PORTUNUS_HOME || join(process.env.HOME || "/tmp", ".portunus");
  try {
    const status = JSON.parse(readFileSync(join(home, "update-status.json"), "utf8"));
    return NextResponse.json(status);
  } catch {
    return NextResponse.json(
      {
        schema: "pantheon.update-status/v1",
        updates: "on",
        installed: "0.35.0",
        latest: null,
        last_result: null,
        notice: null,
        restore_point: null,
      },
      { status: 200 },
    );
  }
}
