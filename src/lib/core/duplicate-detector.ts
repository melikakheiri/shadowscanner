// ─────────────────────────────────────────────────────────
//  Duplicate detection & grouping (Milestone 4)
//  - Never deletes original records
//  - Preserves independent finding IDs
//  - Groups similar reports without double-counting evidence
// ─────────────────────────────────────────────────────────

import { FindingDTO, EvidenceDTO } from "./types";
import { shasum } from "./evidence-quality";

export interface DuplicateGroup {
  groupKey: string;
  canonicalId: string;
  memberIds: string[];
  memberCount: number;
  reason: string;
}

export interface DuplicateAnalysis {
  groups: DuplicateGroup[];
  totalDuplicates: number;
  duplicateCounts: Record<string, number>; // findingId → number of duplicates (excluding self)
  mergedEvidenceCount: number;
}

function normalise(s: string | null | undefined): string {
  return (s ?? "").toLowerCase().trim().replace(/\s+/g, " ");
}

// Strict key: exact (engine, cwe, location, parameter)
function strictFindingKey(f: FindingDTO): string {
  return shasum(
    JSON.stringify({
      e: f.engineCode,
      c: f.cweId ?? "",
      l: normalise(f.location),
      p: normalise(f.parameter),
    })
  );
}

// Fuzzy key: same engine/cwe, location normalised, parameter optional
function fuzzyFindingKey(f: FindingDTO): string {
  const loc = normalise(f.location).replace(/:\d+$/, "");
  return shasum(
    JSON.stringify({
      e: f.engineCode,
      c: f.cweId ?? "",
      l: loc.slice(0, 200),
      t: normalise(f.title).slice(0, 120),
    })
  );
}

export function analyseDuplicates(
  findings: FindingDTO[],
  evidenceByFinding: Record<string, EvidenceDTO[]> = {}
): DuplicateAnalysis {
  const groupsIndex = new Map<string, FindingDTO[]>();
  const keyType = new Map<string, "strict" | "fuzzy">();

  for (const f of findings) {
    const sk = strictFindingKey(f);
    if (!groupsIndex.has(sk)) groupsIndex.set(sk, []);
    groupsIndex.get(sk)!.push(f);
    keyType.set(sk, "strict");
  }

  // Then fuzzy grouping for entries with no strict group match (only one finding)
  const fuzzyIndex = new Map<string, string[]>();
  for (const [key, members] of groupsIndex) {
    if (members.length === 1) {
      const f = members[0]!;
      const fk = fuzzyFindingKey(f);
      if (!fuzzyIndex.has(fk)) fuzzyIndex.set(fk, []);
      fuzzyIndex.get(fk)!.push(key);
    }
  }

  // Merge strict groups that share a fuzzy key when they are singletons
  const finalGroups: DuplicateGroup[] = [];
  const assigned = new Set<string>();

  for (const [fk, strictKeys] of fuzzyIndex) {
    if (strictKeys.length <= 1) continue;
    const members: FindingDTO[] = [];
    for (const sk of strictKeys) {
      const list = groupsIndex.get(sk) ?? [];
      members.push(...list);
      assigned.add(sk);
    }
    const canonical = members.reduce((a, b) =>
      a.createdAt < b.createdAt ? a : b
    );
    finalGroups.push({
      groupKey: `fuzzy:${fk}`,
      canonicalId: canonical.id,
      memberIds: members.map((m) => m.id),
      memberCount: members.length,
      reason: "تشابه در انجین، CWE و محل وقوع",
    });
  }

  for (const [sk, members] of groupsIndex) {
    if (assigned.has(sk)) continue;
    if (members.length > 1) {
      const canonical = members.reduce((a, b) =>
        a.createdAt < b.createdAt ? a : b
      );
      finalGroups.push({
        groupKey: `strict:${sk}`,
        canonicalId: canonical.id,
        memberIds: members.map((m) => m.id),
        memberCount: members.length,
        reason: "یکسان بودن انجین، CWE، موقعیت و پارامتر",
      });
    }
  }

  const duplicateCounts: Record<string, number> = {};
  let totalDuplicates = 0;
  for (const g of finalGroups) {
    for (const id of g.memberIds) {
      if (id === g.canonicalId) {
        duplicateCounts[id] = g.memberCount - 1;
      } else {
        duplicateCounts[id] = 0;
      }
    }
    totalDuplicates += g.memberCount - 1;
  }

  // Calculate total unique evidence (de-duplicated by hash across members of a group)
  let mergedEvidenceCount = 0;
  const globalEvidenceHashes = new Set<string>();
  for (const g of finalGroups) {
    const groupHashes = new Set<string>();
    for (const id of g.memberIds) {
      for (const ev of evidenceByFinding[id] ?? []) {
        const h =
          ev.hash ??
          shasum(
            JSON.stringify({
              t: ev.evidenceType,
              c: ev.contentSnippet ?? "",
              f: ev.filePath ?? "",
              l: ev.lineNumber ?? 0,
            })
          );
        if (!groupHashes.has(h)) {
          groupHashes.add(h);
          globalEvidenceHashes.add(h);
        }
      }
    }
    mergedEvidenceCount += groupHashes.size;
  }
  // For non-grouped findings, count their evidence as well
  for (const f of findings) {
    if (!finalGroups.some((g) => g.memberIds.includes(f.id))) {
      const evs = evidenceByFinding[f.id] ?? [];
      for (const ev of evs) {
        const h =
          ev.hash ??
          shasum(
            JSON.stringify({
              t: ev.evidenceType,
              c: ev.contentSnippet ?? "",
              f: ev.filePath ?? "",
              l: ev.lineNumber ?? 0,
            })
          );
        globalEvidenceHashes.add(h);
      }
    }
  }

  return {
    groups: finalGroups,
    totalDuplicates,
    duplicateCounts,
    mergedEvidenceCount:
      mergedEvidenceCount > 0
        ? globalEvidenceHashes.size
        : Object.values(evidenceByFinding).reduce(
            (sum, e) => sum + e.length,
            0
          ),
  };
}
