import { z } from 'zod';

export const FindingSeveritySchema = z.enum(['critical', 'high', 'medium', 'low']);
export type FindingSeverity = z.infer<typeof FindingSeveritySchema>;

export const FeedbackTierSchema = z.enum([
  'Blocker / Critical',
  'Important / Major',
  'Minor',
  'Nit / Optional'
]);
export type FeedbackTier = z.infer<typeof FeedbackTierSchema>;

export const FindingStatusSchema = z.enum([
  'open',
  'uncertain',
  'verified_fixed',
  'still_open',
  'dismissed',
  'ignored',
  'suppressed'
]);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

export const FindingCategorySchema = z.enum([
  'security',
  'auth',
  'logic',
  'finance',
  'concurrency',
  'null-safety',
  'performance',
  'architecture',
  'migration-drift',
  'testing',
  'documentation',
  'seo',
  'geo',
  'accessibility',
  'dead-code',
  'env-config',
  'reliability',
  'i18n',
  'iac-docker',
  'llm-security',
  'style'
]);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const DebatePositionSchema = z.object({
  status: z.enum(['single_pass', 'agreed', 'contested', 'refuted']),
  reviewer_argument: z.string().optional(),
  skeptic_argument: z.string().optional(),
  resolution_note: z.string().optional()
});

export const BlastRadiusSummarySchema = z.object({
  risk_score: z.number().min(0).max(100),
  direct_callers: z.array(z.string()).default([]),
  affected_tests: z.array(z.string()).default([]),
  impacted_files: z.array(z.string()).default([])
});

export const DataClassSchema = z.enum([
  'PII',
  'PCI',
  'PHI',
  'CREDENTIAL',
  'INTERNAL'
]);
export type SensitiveDataClass = z.infer<typeof DataClassSchema>;

export const ReachabilitySchema = z.enum([
  'external_reachable',
  'internal_callable',
  'isolated_unreachable'
]);
export type FindingReachability = z.infer<typeof ReachabilitySchema>;

export const PatchCoverageSummarySchema = z.object({
  detected: z.boolean(),
  format: z.string().optional(),
  detectedFile: z.string().optional(),
  changedLinesTotal: z.number().int().min(0),
  changedLinesCovered: z.number().int().min(0),
  patchCoveragePercent: z.number().min(0).max(100),
  repoLineCoveragePercent: z.number().min(0).max(100).optional()
});
export type PatchCoverageSummary = z.infer<typeof PatchCoverageSummarySchema>;

export const VerificationStatusSchema = z.enum([
  'ai_verified',
  'static_verified',
  'unverified',
  'contested',
  'refuted'
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const ExecutiveHealthScoreSchema = z.object({
  overall: z.number().min(0).max(100),
  security: z.number().min(0).max(100),
  privacy: z.number().min(0).max(100),
  reliability: z.number().min(0).max(100),
  performance: z.number().min(0).max(100),
  seoGeo: z.number().min(0).max(100),
  architecture: z.number().min(0).max(100)
});
export type ExecutiveHealthScore = z.infer<typeof ExecutiveHealthScoreSchema>;

export const ReviewFindingSchema = z.object({
  id: z.string().min(1),
  severity: FindingSeveritySchema,
  tier: FeedbackTierSchema.optional(),
  confidence: z.number().min(0).max(1),
  category: FindingCategorySchema,
  title: z.string().min(1),
  body: z.string().min(1),
  file: z.string().min(1),
  line_start: z.number().int().min(1),
  line_end: z.number().int().min(1),
  symbol: z.string().optional(),
  source: z.enum(['sast', 'ast', 'ai', 'debate', 'adversarial', 'ultrareview', 'hybrid']).default('hybrid'),
  rule_id: z.string().optional(),
  cwe: z.string().optional(),
  cveId: z.string().optional(),
  epssScore: z.number().min(0).max(1).optional(),
  epssPercentile: z.number().min(0).max(1).optional(),
  cisaKev: z.boolean().optional(),
  blast_radius: BlastRadiusSummarySchema,
  recommendation: z.string().min(1),
  patch_suggestion: z.string().optional(),
  evidence: z.string().optional(),
  reachability: ReachabilitySchema.optional(),
  data_class: DataClassSchema.optional(),
  data_classification_reasons: z.array(z.string()).optional(),
  call_path: z.array(z.string()).optional(),
  corroborated_by: z.array(z.string()).optional(),
  compliance_tags: z.array(z.string()).optional(),
  archeology: z.object({
    commitSha: z.string(),
    ageDays: z.number(),
    author: z.string(),
    summary: z.string()
  }).optional(),
  debate: DebatePositionSchema.optional(),
  architectureSplitPlan: z.object({
    reason: z.string(),
    instabilityScore: z.number().min(0).max(1),
    ca: z.number().int().min(0),
    ce: z.number().int().min(0),
    suggestedModules: z.array(z.object({
      targetFile: z.string(),
      symbols: z.array(z.string()),
      rationale: z.string()
    }))
  }).optional(),
  status: FindingStatusSchema.default('open'),
  verificationStatus: VerificationStatusSchema.optional()
});
export type ReviewFinding = z.infer<typeof ReviewFindingSchema>;

export const MergeGateSchema = z.object({
  passed: z.boolean(),
  blockers_count: z.number().int().min(0),
  high_count: z.number().int().min(0),
  unverified_high_count: z.number().int().min(0).optional(),
  degraded: z.boolean().optional(),
  reason: z.string()
});

export const AuditDepthSchema = z.enum(['quick', 'standard', 'deep', 'exhaustive_fortress']);
export type AuditDepth = z.infer<typeof AuditDepthSchema>;

/** Normalize legacy/deprecated depth aliases (`exhaustive_fortress` -> `deep`) cleanly. */
export function normalizeAuditDepth(depth?: string | null): 'quick' | 'standard' | 'deep' {
  if (depth === 'quick') return 'quick';
  if (depth === 'deep' || depth === 'exhaustive_fortress') return 'deep';
  return 'standard';
}

export function isDeepAuditDepth(depth?: string | null): boolean {
  return depth === 'deep' || depth === 'exhaustive_fortress';
}

export const PipelineStageTimingSchema = z.object({
  stage: z.number().int().min(1).max(7),
  name: z.string(),
  durationMs: z.number().int().min(0),
  itemsProcessed: z.number().int().min(0).optional()
});
export type PipelineStageTiming = z.infer<typeof PipelineStageTimingSchema>;

export const PipelineDiagnosticTraceSchema = z.object({
  timestamp: z.string(),
  stage: z.number().int().min(1).max(7),
  batch: z.number().int().min(0).optional(),
  fileRange: z.string().optional(),
  provider: z.string().optional(),
  model: z.string().optional(),
  status: z.number().int().optional(),
  payloadBytes: z.number().int().min(0).optional(),
  outcome: z.enum(['ok', 'bisected', 'retried', 'fallback', 'skipped', 'error']),
  detail: z.string().optional()
});
export type PipelineDiagnosticTraceEntry = z.infer<typeof PipelineDiagnosticTraceSchema>;

export const PipelineMetricsSchema = z.object({
  stagesCompleted: z.number().int().min(1).max(7),
  stagesTotal: z.number().int().min(1).max(7).optional(),
  scanStatus: z.enum(['complete', 'partial', 'degraded']).optional(),
  filesAuditedByAi: z.number().int().min(0),
  totalEligibleFiles: z.number().int().min(0),
  filesSkippedBuildVendor: z.number().int().min(0).optional(),
  deduplicatedCount: z.number().int().min(0).optional(),
  aiVerifiedCount: z.number().int().min(0).optional(),
  staticVerifiedCount: z.number().int().min(0).optional(),
  unverifiedCount: z.number().int().min(0).optional(),
  frameworkDetected: z.string().optional(),
  executiveHealthScore: ExecutiveHealthScoreSchema.optional(),
  actualTokensUsed: z.number().int().min(0),
  agent2VerifiedCount: z.number().int().min(0),
  agent2RefutedCount: z.number().int().min(0),
  agent2ContestedCount: z.number().int().min(0).optional(),
  auditDepth: AuditDepthSchema.optional(),
  chunksProcessed: z.number().int().min(0).optional(),
  totalChunks: z.number().int().min(0).optional(),
  variantsFound: z.number().int().min(0).optional(),
  resumedFromCheckpoint: z.boolean().optional(),
  phasesExecuted: z.number().int().min(0).optional(),
  budgetStoppedEarly: z.boolean().optional(),
  budgetWarning: z.string().optional(),
  elapsedMs: z.number().int().min(0).optional(),
  totalLinesScanned: z.number().int().min(0).optional(),
  filesPerMin: z.number().min(0).optional(),
  linesPerSec: z.number().min(0).optional(),
  stageTimings: z.array(PipelineStageTimingSchema).optional(),
  diagnosticTraces: z.array(PipelineDiagnosticTraceSchema).optional(),
  discoveryModel: z.string().optional(),
  verifierModel: z.string().optional(),
  lastAiError: z.string().optional(),
  slicesTotal: z.number().int().min(0).optional(),
  slicesPartial: z.number().int().min(0).optional(),
  verifierFailedBatches: z.number().int().min(0).optional(),
  verifierError: z.string().optional(),
  partialCoverageWarning: z.string().optional(),
  testFilesCount: z.number().int().min(0).optional(),
  nonCodeFilesCount: z.number().int().min(0).optional(),
  prEffectiveScope: z.enum(['incremental_delta', 'full_pr', 'single_commit']).optional(),
  prScopeNote: z.string().optional()
});
export type PipelineMetrics = z.infer<typeof PipelineMetricsSchema>;

export const ReviewOutputSchema = z.object({
  verdict: z.enum(['approve', 'needs-attention']),
  summary: z.string(),
  merge_gate: MergeGateSchema,
  findings: z.array(ReviewFindingSchema),
  next_steps: z.array(z.string()),
  seoScore: z.number().min(0).max(100).optional(),
  geoScore: z.number().min(0).max(100).optional(),
  patchCoveragePercent: z.number().min(0).max(100).optional(),
  coverageSummary: PatchCoverageSummarySchema.optional(),
  pipelineMetrics: PipelineMetricsSchema.optional()
});
export type ReviewOutput = z.infer<typeof ReviewOutputSchema>;

export const ReviewTargetSchema = z.enum([
  'local_uncommitted',
  'branch_diff',
  'pr',
  'main_full',
  'directory'
]);
export type ReviewTarget = z.infer<typeof ReviewTargetSchema>;

export const ReviewModeSchema = z.enum([
  'comprehensive',
  'ultrareview',
  'fast',
  'deep',
  'debate',
  'adversarial',
  'security',
  'docs',
  'seo-geo',
  'test-suite'
]);
export type ReviewMode = z.infer<typeof ReviewModeSchema>;

export type WorkLane =
  | 'security'
  | 'logic-finance'
  | 'performance'
  | 'architecture-docs'
  | 'tests'
  | 'autofix';

export interface NormalizedDiagnostic {
  ruleId: string;
  tool: string;
  severity: FindingSeverity;
  category: FindingCategory;
  file: string;
  lineStart: number;
  lineEnd: number;
  columnStart?: number;
  columnEnd?: number;
  message: string;
  cwe?: string;
  cveId?: string;
  epssScore?: number;
  epssPercentile?: number;
  cisaKev?: boolean;
  suggestion?: string;
  snippet?: string;
}

export interface AstNodeRecord {
  id: string;
  repoId: string;
  file: string;
  kind: 'function' | 'class' | 'method' | 'interface' | 'route' | 'sql_table' | 'test' | 'module';
  name: string;
  qualifiedName: string;
  lineStart: number;
  lineEnd: number;
  signature?: string;
  language: string;
  cyclomaticComplexity?: number;
  cognitiveComplexity?: number;
  lineCount?: number;
}

export interface AstEdgeRecord {
  id: string;
  repoId: string;
  sourceNodeId: string;
  targetName: string;
  targetNodeId?: string;
  kind: 'calls' | 'imports' | 'inherits' | 'tests';
  file: string;
  line: number;
}

export interface BlastRadiusQueryResult {
  riskScore: number;
  directCallers: Array<{ file: string; name: string; line: number }>;
  dependents: string[];
  affectedTests: string[];
  contextSlices: Array<{ file: string; lineStart: number; lineEnd: number; reason: string }>;
}

/**
 * Canonical JSON Schema (Draft 2020-12) corresponding to `review-output.schema.json`.
 */
export const REVIEW_OUTPUT_JSON_SCHEMA = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'https://codepulse.dev/schemas/review-output.schema.json',
  title: 'CodePulseReviewOutput',
  type: 'object',
  required: ['verdict', 'summary', 'merge_gate', 'findings', 'next_steps'],
  additionalProperties: false,
  properties: {
    verdict: { type: 'string', enum: ['approve', 'needs-attention'] },
    summary: { type: 'string' },
    merge_gate: {
      type: 'object',
      required: ['passed', 'blockers_count', 'high_count', 'reason'],
      properties: {
        passed: { type: 'boolean' },
        blockers_count: { type: 'integer', minimum: 0 },
        high_count: { type: 'integer', minimum: 0 },
        reason: { type: 'string' }
      }
    },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        required: [
          'id',
          'severity',
          'confidence',
          'category',
          'title',
          'body',
          'file',
          'line_start',
          'line_end',
          'blast_radius',
          'recommendation',
          'status'
        ],
        properties: {
          id: { type: 'string' },
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
          tier: {
            type: 'string',
            enum: ['Blocker / Critical', 'Important / Major', 'Minor', 'Nit / Optional']
          },
          confidence: { type: 'number', minimum: 0, maximum: 1 },
          category: {
            type: 'string',
            enum: [
              'security',
              'auth',
              'logic',
              'finance',
              'concurrency',
              'null-safety',
              'performance',
              'architecture',
              'migration-drift',
              'testing',
              'documentation',
              'seo',
              'geo',
              'accessibility',
              'dead-code',
              'env-config',
              'reliability',
              'i18n',
              'iac-docker',
              'llm-security',
              'style'
            ]
          },
          title: { type: 'string' },
          body: { type: 'string' },
          file: { type: 'string' },
          line_start: { type: 'integer', minimum: 1 },
          line_end: { type: 'integer', minimum: 1 },
          symbol: { type: 'string' },
          source: { type: 'string', enum: ['sast', 'ast', 'ai', 'debate', 'adversarial', 'ultrareview', 'hybrid'] },
          rule_id: { type: 'string' },
          blast_radius: {
            type: 'object',
            required: ['risk_score', 'direct_callers', 'affected_tests', 'impacted_files'],
            properties: {
              risk_score: { type: 'number', minimum: 0, maximum: 100 },
              direct_callers: { type: 'array', items: { type: 'string' } },
              affected_tests: { type: 'array', items: { type: 'string' } },
              impacted_files: { type: 'array', items: { type: 'string' } }
            }
          },
          recommendation: { type: 'string' },
          patch_suggestion: { type: 'string' },
          evidence: { type: 'string' },
          reachability: { type: 'string', enum: ['external_reachable', 'internal_callable', 'isolated_unreachable'] },
          call_path: { type: 'array', items: { type: 'string' } },
          compliance_tags: { type: 'array', items: { type: 'string' } },
          status: {
            type: 'string',
            enum: ['open', 'uncertain', 'verified_fixed', 'still_open', 'dismissed']
          }
        }
      }
    },
    next_steps: {
      type: 'array',
      items: { type: 'string' }
    },
    seoScore: { type: 'number', minimum: 0, maximum: 100 },
    geoScore: { type: 'number', minimum: 0, maximum: 100 },
    patchCoveragePercent: { type: 'number', minimum: 0, maximum: 100 }
  }
} as const;

export function mapSeverityToTier(severity: FindingSeverity): FeedbackTier {
  switch (severity) {
    case 'critical':
      return 'Blocker / Critical';
    case 'high':
      return 'Important / Major';
    case 'medium':
      return 'Minor';
    case 'low':
      return 'Nit / Optional';
  }
}
