import type { DatabaseSync } from 'node:sqlite';
import type { TimeSeriesAnalytics } from '../math/math-engine.js';
import type { ReviewFinding, ReviewOutput } from '../types/review.js';
import { maskSecrets } from '../utils/platform.js';

export type RepoSourceType =
  | 'local'
  | 'github'
  | 'external_public'
  | 'gitlab'
  | 'bitbucket'
  | 'azure-devops'
  | 'gitea'
  | 'generic-git';

export interface RepoRecord {
  id: string;
  name: string;
  localPath: string | null;
  githubOwner: string | null;
  githubRepo: string | null;
  defaultBranch: string;
  authMode: 'local' | 'pat' | 'github_app';
  sourceType: RepoSourceType;
  isOwnedByUser: boolean;
  providerUrl: string | null;
  autofixEnabled: boolean;
  lastIndexedSha: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface JobRow {
  id: string;
  repoId: string;
  repoName?: string;
  target: string;
  mode: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  progress: number;
  currentStep: string | null;
  baseRef: string | null;
  headRef: string | null;
  prNumber: number | null;
  verdict: string | null;
  mergeGatePassed: boolean | null;
  summary: string | null;
  resultJson: ReviewOutput | null;
  tokensUsed: number;
  estimatedCostUsd: number;
  errorMessage: string | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
}

export interface OutputRuleRecord {
  id: string;
  repoId: string | null;
  exportDir: string;
  filenameTemplate: string;
  autoSave: boolean;
  postGithubComments: boolean;
  commentPolicy: 'fresh_per_commit' | 'update_summary';
  minSeverity: 'critical' | 'high' | 'medium' | 'low';
  updatedAt: string;
}

export interface SliceRecord {
  id: string;
  repoId: string;
  jobId: string | null;
  name: string;
  domain: string;
  files: string[];
  treeSha: string | null;
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed';
  riskScore: number;
  summary: string | null;
  updatedAt: string;
}

export interface PatchAttemptRecord {
  id: string;
  findingId: string;
  repoId: string;
  worktreePath: string;
  branchName: string;
  diffPatch: string;
  checksPassed: boolean;
  checksOutput: string | null;
  status: 'uncertain' | 'verified_fixed' | 'still_open' | 'discarded';
  prUrl: string | null;
  createdAt: string;
  revalidatedAt: string | null;
}

export interface PrThreadRecord {
  id: string;
  repoId: string;
  prNumber: number;
  githubCommentId: string | null;
  file: string;
  line: number;
  findingId: string | null;
  status: 'open' | 'resolved' | 'still_open';
  lastCommitSha: string | null;
  roundNumber: number;
  updatedAt: string;
}

export interface PrReviewCheckpointRecord {
  repoId: string;
  prNumber: number;
  baseRef: string;
  lastReviewedHeadSha: string;
  lastReviewedJobId: string | null;
  reviewedCommits: string[];
  updatedAt: string;
}

export type PrRuleFeedbackSignal = 'thumbs_up' | 'thumbs_down' | 'false_positive' | 'ignore';

export interface PrRuleFeedbackRecord {
  repoId: string;
  ruleId: string;
  thumbsUp: number;
  thumbsDown: number;
  fpReports: number;
  ignoreReports: number;
  suppressionWeight: number;
  autoDemoted: boolean;
  lastSignal: PrRuleFeedbackSignal;
  lastActor: string | null;
  lastNote: string | null;
  updatedAt: string;
}

export interface PolicyOverrideAuditRecord {
  id: string;
  seq: number;
  repoId: string | null;
  jobId: string | null;
  findingId: string | null;
  actor: string;
  actorRole: string;
  ruleId: string;
  reason: string;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

export interface ScanCheckpointRecord {
  id: string;
  repoId: string;
  jobId: string | null;
  mode: string;
  auditDepth: string;
  chunkKey: string;
  filePath: string;
  startLine: number;
  endLine: number;
  status: string;
  findings: ReviewFinding[];
  tokensUsed: number;
  updatedAt: string;
}

export interface SeoGeoRunSummary {
  id: string;
  repoId: string | null;
  url: string;
  mode: 'code' | 'live';
  seoScore: number;
  geoScore: number;
  vitalsScore: number;
  a11yScore: number;
  desktopLcpMs: number | null;
  mobileLcpMs: number | null;
  desktopCls: number | null;
  mobileCls: number | null;
  createdAt: string;
}

export interface SeoGeoRunRecord extends SeoGeoRunSummary {
  resultJson: unknown;
}

export interface RepoScheduleRecord {
  repoId: string;
  watchEnabled: boolean;
  intervalMinutes: number;
  cronExpr: string | null;
  paused: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  updatedAt: string;
}

export interface RepoGroupRecord {
  id: string;
  name: string;
  description?: string;
  repoIds: string[];
  createdAt: string;
  updatedAt: string;
}

export interface PulseHistoryRecord {
  id: string;
  repoId: string;
  jobId: string | null;
  pulseScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  totalFindings: number;
  createdAt: string;
}

export interface SecurityTrendsReport {
  repoId: string;
  days: number;
  latestPulseScore: number;
  scoreDelta: number;
  openCount: number;
  fixedCount: number;
  mttrHours: number;
  topCategories: Array<{ category: string; count: number }>;
  series: Array<{
    date: string;
    createdAt: string;
    pulseScore: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    totalFindings: number;
  }>;
  analytics?: TimeSeriesAnalytics;
  giniConcentration?: number;
}

export interface DbStoreContext {
  readonly db: DatabaseSync;
  readonly dbPath: string;
  readonly vecExtensionLoaded: boolean;
  withWriteRetry<T>(fn: () => T, maxRetries?: number): T;
}

export function computePulseScore(counts: {
  critical: number;
  high: number;
  medium: number;
  low: number;
}): number {
  const penalty =
    counts.critical * 22 + counts.high * 10 + counts.medium * 4 + counts.low * 1;
  return Math.max(0, Math.min(100, 100 - penalty));
}

export function maskSecretsDeep<T>(val: T): T {
  if (typeof val === 'string') {
    return maskSecrets(val) as unknown as T;
  }
  if (Array.isArray(val)) {
    return val.map((item) => maskSecretsDeep(item)) as unknown as T;
  }
  if (val && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[k] = maskSecretsDeep(v);
    }
    return out as T;
  }
  return val;
}
