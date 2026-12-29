import { NextResponse } from "next/server";
import { ENGINE_LIST } from "@/lib/core/engines";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({
    ok: true,
    engines: ENGINE_LIST.map((e) => ({
      code: e.code,
      name: e.name,
      version: e.version,
      description: e.description,
    })),
  });
}
