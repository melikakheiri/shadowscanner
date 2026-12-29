import { NextResponse } from "next/server";
import { askAssistant, DEFAULT_OLLAMA_MODEL } from "@/lib/core/ollama-assistant";
import { getFinding, listEvidenceForFinding, listFindings } from "@/lib/db/repositories";
import type { AssistantContext } from "@/lib/core/ollama-assistant";
import type { FindingDTO, EvidenceDTO } from "@/lib/core/types";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      mode?: AssistantContext["mode"];
      findingId?: string;
    };
    const mode = body.mode ?? "limitations";
    let finding: FindingDTO | undefined;
    let evidence: EvidenceDTO[] = [];
    if (body.findingId) {
      const f = await getFinding(body.findingId);
      if (f) {
        finding = f;
        evidence = await listEvidenceForFinding(body.findingId);
      }
    }
    const allFindings =
      mode === "summarize" ? await listFindings() : [];

    const result = await askAssistant(
      { mode, finding, evidence },
      allFindings
    );
    return NextResponse.json({
      ok: true,
      result,
      defaultModel: DEFAULT_OLLAMA_MODEL,
    });
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
