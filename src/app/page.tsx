import { db } from "@/db";
import { sql } from "drizzle-orm";
import Dashboard from "./dashboard";
import { getDashboardStats, listFindings, listAllEvidence } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  // Verify DB works
  await db.execute(sql`select 1`);
  const stats = await getDashboardStats();
  const findings = await listFindings();
  const evidence = await listAllEvidence();
  return (
    <Dashboard
      initialStats={stats}
      initialFindings={findings}
      initialEvidenceCount={evidence.length}
    />
  );
}
