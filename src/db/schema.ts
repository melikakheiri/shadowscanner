import {
  pgTable,
  serial,
  varchar,
  text,
  integer,
  timestamp,
  boolean,
  jsonb,
  uuid,
  doublePrecision,
} from "drizzle-orm/pg-core";
import { relations } from "drizzle-orm";
import { sql } from "drizzle-orm";

// ─────────────────────────────────────────────────────────
//  SCANS
// ─────────────────────────────────────────────────────────
export const scans = pgTable("scans", {
  id: uuid("id").defaultRandom().primaryKey(),
  name: varchar("name", { length: 255 }).notNull(),
  targetUrl: text("target_url"),
  targetType: varchar("target_type", { length: 50 }).default("source_code"),
  engineVersion: varchar("engine_version", { length: 64 }),
  startedAt: timestamp("started_at").defaultNow(),
  finishedAt: timestamp("finished_at"),
  status: varchar("status", { length: 32 }).default("running"),
  config: jsonb("config").$type<Record<string, unknown>>().default({}),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  FINDINGS – the central vulnerability report
// ─────────────────────────────────────────────────────────
export const findings = pgTable("findings", {
  id: uuid("id").defaultRandom().primaryKey(),
  scanId: uuid("scan_id").references(() => scans.id, { onDelete: "cascade" }),
  engineCode: varchar("engine_code", { length: 64 }).notNull(),
  title: text("title").notNull(),
  description: text("description"),
  severity: varchar("severity", { length: 16 }).notNull().default("medium"),
  confidence: doublePrecision("confidence").notNull().default(0.5),
  category: varchar("category", { length: 128 }),
  cweId: varchar("cwe_id", { length: 32 }),
  location: text("location"),
  parameter: varchar("parameter", { length: 255 }),
  riskScore: doublePrecision("risk_score").default(0),

  // Triage / validation
  status: varchar("status", { length: 32 }).default("open").notNull(), // open | confirmed | false_positive | uncertain | resolved
  validation: varchar("validation", { length: 32 }).default("pending"), // pending | validated | rejected | needs_review
  validationResult: text("validation_result"),
  validationSource: varchar("validation_source", { length: 64 }), // engine | human | correlation | rule

  // ── New fields from Milestone 6 ──────────────────────
  evidenceQuality: varchar("evidence_quality", { length: 32 }).default("MISSING"),
  evidenceQualityScore: doublePrecision("evidence_quality_score").default(0),
  assessmentReason: text("assessment_reason"),
  evidenceSource: varchar("evidence_source", { length: 128 }),
  duplicateCount: integer("duplicate_count").default(0),
  requiresReview: boolean("requires_review").default(false),
  assessmentTimestamp: timestamp("assessment_timestamp"),
  assessmentVersion: varchar("assessment_version", { length: 32 }),
  missingFields: jsonb("missing_fields").$type<string[]>().default([]),
  consistencyStatus: varchar("consistency_status", { length: 32 }).default("UNKNOWN"),

  duplicateGroupId: uuid("duplicate_group_id"),
  humanReviewer: varchar("human_reviewer", { length: 128 }),
  humanDecision: varchar("human_decision", { length: 32 }), // confirmed | rejected | pending
  humanNotes: text("human_notes"),
  isSimulated: boolean("is_simulated").default(false),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  EVIDENCE – individual artefacts attached to findings
// ─────────────────────────────────────────────────────────
export const evidence = pgTable("evidence", {
  id: uuid("id").defaultRandom().primaryKey(),
  findingId: uuid("finding_id")
    .notNull()
    .references(() => findings.id, { onDelete: "cascade" }),
  evidenceType: varchar("evidence_type", { length: 64 }).notNull(), // request | response | code_snippet | stack_trace | log_entry | taint_trace | config
  source: varchar("source", { length: 128 }), // which engine / tool produced it
  sourceVersion: varchar("source_version", { length: 32 }),
  title: text("title"),
  rawData: jsonb("raw_data").$type<Record<string, unknown>>(),
  contentSnippet: text("content_snippet"),
  filePath: text("file_path"),
  lineNumber: integer("line_number"),
  requestMethod: varchar("request_method", { length: 16 }),
  requestUrl: text("request_url"),
  responseCode: integer("response_code"),
  timestamp: timestamp("timestamp").defaultNow(),
  isTemplate: boolean("is_template").default(false),
  hash: varchar("hash", { length: 64 }), // dedup key
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  ENGINE_RUNS – metadata about each engine execution
// ─────────────────────────────────────────────────────────
export const engineRuns = pgTable("engine_runs", {
  id: uuid("id").defaultRandom().primaryKey(),
  scanId: uuid("scan_id").references(() => scans.id, { onDelete: "cascade" }),
  engineCode: varchar("engine_code", { length: 64 }).notNull(),
  engineName: varchar("engine_name", { length: 128 }),
  engineVersion: varchar("engine_version", { length: 32 }),
  startedAt: timestamp("started_at").defaultNow(),
  finishedAt: timestamp("finished_at"),
  findingsCount: integer("findings_count").default(0),
  tpCount: integer("tp_count").default(0),
  tnCount: integer("tn_count").default(0),
  fpCount: integer("fp_count").default(0),
  fnCount: integer("fn_count").default(0),
  evidenceCompleteness: doublePrecision("evidence_completeness"),
  duplicateRate: doublePrecision("duplicate_rate"),
  verified: boolean("verified").default(false), // whether ground-truth exists
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  QUALITY_ASSESSMENTS – audit log of every assessment
// ─────────────────────────────────────────────────────────
export const qualityAssessments = pgTable("quality_assessments", {
  id: uuid("id").defaultRandom().primaryKey(),
  findingId: uuid("finding_id")
    .notNull()
    .references(() => findings.id, { onDelete: "cascade" }),
  evidenceQuality: varchar("evidence_quality", { length: 32 }).notNull(),
  evidenceQualityScore: doublePrecision("evidence_quality_score").notNull(),
  assessmentReason: text("assessment_reason"),
  missingFields: jsonb("missing_fields").$type<string[]>().default([]),
  consistencyStatus: varchar("consistency_status", { length: 32 }),
  duplicateCount: integer("duplicate_count").default(0),
  requiresReview: boolean("requires_review").default(false),
  assessmentVersion: varchar("assessment_version", { length: 32 }).notNull(),
  criteriaScores: jsonb("criteria_scores").$type<Record<string, number>>().default({}),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  TRIAGE_HISTORY – record of triage decisions over time
// ─────────────────────────────────────────────────────────
export const triageHistory = pgTable("triage_history", {
  id: uuid("id").defaultRandom().primaryKey(),
  findingId: uuid("finding_id")
    .notNull()
    .references(() => findings.id, { onDelete: "cascade" }),
  previousStatus: varchar("previous_status", { length: 32 }),
  newStatus: varchar("new_status", { length: 32 }).notNull(),
  previousValidation: varchar("previous_validation", { length: 32 }),
  newValidation: varchar("new_validation", { length: 32 }),
  changedBy: varchar("changed_by", { length: 128 }), // engine | human:<name> | quality_assessor
  reason: text("reason"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  OFFLINE_TEST_CASES – ground-truth for engine evaluation
// ─────────────────────────────────────────────────────────
export const offlineTestCases = pgTable("offline_test_cases", {
  id: uuid("id").defaultRandom().primaryKey(),
  engineCode: varchar("engine_code", { length: 64 }).notNull(),
  inputPayload: jsonb("input_payload").$type<Record<string, unknown>>().notNull(),
  expectedFinding: boolean("expected_finding").notNull(),
  expectedSeverity: varchar("expected_severity", { length: 16 }),
  groundTruth: varchar("ground_truth", { length: 32 }).notNull(), // TP | TN | FP | FN
  label: varchar("label", { length: 255 }),
  notes: text("notes"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// ─────────────────────────────────────────────────────────
//  Relations
// ─────────────────────────────────────────────────────────
export const scansRelations = relations(scans, ({ many }) => ({
  findings: many(findings),
  engineRuns: many(engineRuns),
}));

export const findingsRelations = relations(findings, ({ one, many }) => ({
  scan: one(scans, { fields: [findings.scanId], references: [scans.id] }),
  evidence: many(evidence),
  assessments: many(qualityAssessments),
  triageHistory: many(triageHistory),
}));

export const evidenceRelations = relations(evidence, ({ one }) => ({
  finding: one(findings, { fields: [evidence.findingId], references: [findings.id] }),
}));

export const engineRunsRelations = relations(engineRuns, ({ one }) => ({
  scan: one(scans, { fields: [engineRuns.scanId], references: [scans.id] }),
}));

export const qualityAssessmentsRelations = relations(qualityAssessments, ({ one }) => ({
  finding: one(findings, { fields: [qualityAssessments.findingId], references: [findings.id] }),
}));

export const triageHistoryRelations = relations(triageHistory, ({ one }) => ({
  finding: one(findings, { fields: [triageHistory.findingId], references: [findings.id] }),
}));

export default {
  scans,
  findings,
  evidence,
  engineRuns,
  qualityAssessments,
  triageHistory,
  offlineTestCases,
};
