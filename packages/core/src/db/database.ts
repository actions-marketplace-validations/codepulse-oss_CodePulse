import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { LOCAL_EMBEDDING_DIM } from '../ai/local-embeddings.js';
import type { AstEdgeRecord, AstNodeRecord, FindingStatus, ReviewFinding } from '../types/review.js';
import { FindingsStore } from './findings-store.js';
import { JobsStore } from './jobs-store.js';
import { PrFeedbackStore } from './pr-feedback-store.js';
import { ReposStore } from './repos-store.js';
import { SQLITE_SCHEMA_SQL } from './schema.js';
import type {
  DbStoreContext,
  JobRow,
  OutputRuleRecord,
  PatchAttemptRecord,
  PolicyOverrideAuditRecord,
  PrReviewCheckpointRecord,
  PrRuleFeedbackRecord,
  PrThreadRecord,
  PulseHistoryRecord,
  RepoGroupRecord,
  RepoRecord,
  RepoScheduleRecord,
  ScanCheckpointRecord,
  SecurityTrendsReport,
  SeoGeoRunRecord,
  SeoGeoRunSummary,
  SliceRecord
} from './store-types.js';

export * from './store-types.js';

function isSqliteBusyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /SQLITE_BUSY|database is locked|database table is locked/i.test(msg);
}

function sleepSyncMs(ms: number): void {
  const safeMs = Math.max(10, Math.min(2000, Math.floor(ms)));
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, safeMs);
  } catch {
    const deadline = Date.now() + safeMs;
    while (Date.now() < deadline) {
      // fallback wait
    }
  }
}

export class CodePulseDatabase implements DbStoreContext {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;
  public readonly vecExtensionLoaded: boolean = false;
  public readonly repos: ReposStore;
  public readonly jobs: JobsStore;
  public readonly findings: FindingsStore;
  public readonly prFeedback: PrFeedbackStore;

  constructor(dbPath: string = ':memory:') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    try {
      this.db = new DatabaseSync(dbPath, { allowExtension: true });
    } catch {
      this.db = new DatabaseSync(dbPath);
    }
    try {
      const req = createRequire(import.meta.url);
      const sqliteVec = req('sqlite-vec') as { load?: (db: DatabaseSync) => void };
      if (typeof sqliteVec?.load === 'function') {
        sqliteVec.load(this.db);
        this.vecExtensionLoaded = true;
      }
    } catch {
      this.vecExtensionLoaded = false;
    }
    this.db.exec('PRAGMA busy_timeout = 15000;');
    this.withWriteRetry(() => {
      if (dbPath !== ':memory:') {
        const jmRow = this.db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
        const currentJm = String(jmRow?.journal_mode ?? '').toLowerCase();
        if (currentJm !== 'wal') {
          this.db.exec('PRAGMA journal_mode = WAL;');
        }
        this.db.exec('PRAGMA synchronous = NORMAL;');
      }
      this.db.exec('PRAGMA foreign_keys = ON;');
      const schemaWithoutJournal = SQLITE_SCHEMA_SQL.replace(/PRAGMA journal_mode = WAL;\s*/i, '');
      this.db.exec(schemaWithoutJournal);
      this.ensureVectorTables();
      this.ensureAdditiveSchemaColumns();
    });

    this.repos = new ReposStore(this);
    this.jobs = new JobsStore(this, this.repos);
    this.findings = new FindingsStore(this);
    this.prFeedback = new PrFeedbackStore(this);
  }

  private ensureVectorTables(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS code_chunk_vectors (
        vec_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        file TEXT NOT NULL,
        symbol TEXT NOT NULL DEFAULT '',
        line_start INTEGER NOT NULL DEFAULT 1,
        line_end INTEGER NOT NULL DEFAULT 1,
        preview TEXT NOT NULL DEFAULT '',
        embedding_blob BLOB NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_code_chunk_vectors_repo ON code_chunk_vectors(repo_id);

      CREATE TABLE IF NOT EXISTS brain_memory_vectors (
        vec_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id TEXT NOT NULL UNIQUE,
        repo_id TEXT NOT NULL,
        embedding_blob BLOB NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_brain_memory_vectors_repo ON brain_memory_vectors(repo_id);
    `);

    if (this.vecExtensionLoaded) {
      try {
        this.db.exec(`
          CREATE VIRTUAL TABLE IF NOT EXISTS vec_code_chunks USING vec0(
            embedding float[${LOCAL_EMBEDDING_DIM}]
          );
          CREATE VIRTUAL TABLE IF NOT EXISTS vec_brain_memory USING vec0(
            embedding float[${LOCAL_EMBEDDING_DIM}]
          );
        `);
      } catch {
        // Ignore if extension table creation fails on restricted builds
      }
    }
  }

  withWriteRetry<T>(fn: () => T, maxRetries = 6): T {
    const backoffMs = [120, 220, 350, 500, 600, 600];
    let attempt = 0;
    while (true) {
      try {
        return fn();
      } catch (err) {
        if (!isSqliteBusyError(err) || attempt >= maxRetries) {
          throw err;
        }
        sleepSyncMs(backoffMs[Math.min(attempt, backoffMs.length - 1)] ?? 500);
        attempt++;
      }
    }
  }

  private ensureAdditiveSchemaColumns(): void {
    const rows = this.db.prepare('PRAGMA table_info(repos)').all() as Array<{ name?: string }>;
    const cols = new Set(rows.map((r) => String(r.name ?? '')));
    if (!cols.has('source_type')) {
      this.db.exec("ALTER TABLE repos ADD COLUMN source_type TEXT NOT NULL DEFAULT 'local'");
    }
    if (!cols.has('is_owned_by_user')) {
      this.db.exec('ALTER TABLE repos ADD COLUMN is_owned_by_user INTEGER NOT NULL DEFAULT 1');
    }
    if (!cols.has('provider_url')) {
      this.db.exec('ALTER TABLE repos ADD COLUMN provider_url TEXT');
    }
    const astRows = this.db.prepare('PRAGMA table_info(ast_nodes)').all() as Array<{ name?: string }>;
    const astCols = new Set(astRows.map((r) => String(r.name ?? '')));
    if (!astCols.has('cyclomatic_complexity')) {
      this.db.exec('ALTER TABLE ast_nodes ADD COLUMN cyclomatic_complexity INTEGER NOT NULL DEFAULT 1');
    }
    if (!astCols.has('cognitive_complexity')) {
      this.db.exec('ALTER TABLE ast_nodes ADD COLUMN cognitive_complexity INTEGER NOT NULL DEFAULT 0');
    }
    if (!astCols.has('line_count')) {
      this.db.exec('ALTER TABLE ast_nodes ADD COLUMN line_count INTEGER NOT NULL DEFAULT 1');
    }
    const findingRows = this.db.prepare('PRAGMA table_info(findings)').all() as Array<{ name?: string }>;
    const findingCols = new Set(findingRows.map((r) => String(r.name ?? '')));
    if (!findingCols.has('metadata_json')) {
      this.db.exec('ALTER TABLE findings ADD COLUMN metadata_json TEXT');
    }
  }

  close(): void {
    try {
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      }
    } catch {
      // Ignore checkpoint errors during teardown
    }
    this.db.close();
  }

  // --- Delegated Repos & Settings ---
  upsertRepo(input: Parameters<ReposStore['upsertRepo']>[0]): RepoRecord {
    return this.repos.upsertRepo(input);
  }
  clearRepoLocalPath(repoId: string): boolean {
    return this.repos.clearRepoLocalPath(repoId);
  }
  getRepo(id: string): RepoRecord | null {
    return this.repos.getRepo(id);
  }
  getRepoByLocalPath(localPath: string): RepoRecord | null {
    return this.repos.getRepoByLocalPath(localPath);
  }
  listRepos(): RepoRecord[] {
    return this.repos.listRepos();
  }
  updateRepoIndexedSha(repoId: string, sha: string): void {
    this.repos.updateRepoIndexedSha(repoId, sha);
  }
  deleteRepo(repoId: string): boolean {
    return this.repos.deleteRepo(repoId);
  }
  setSetting(key: string, value: unknown): void {
    this.repos.setSetting(key, value);
  }
  getSetting<T = unknown>(key: string, defaultValue?: T): T | undefined {
    return this.repos.getSetting(key, defaultValue);
  }
  listRepoGroups(): RepoGroupRecord[] {
    return this.repos.listRepoGroups();
  }
  upsertRepoGroup(input: Parameters<ReposStore['upsertRepoGroup']>[0]): RepoGroupRecord {
    return this.repos.upsertRepoGroup(input);
  }
  deleteRepoGroup(groupId: string): boolean {
    return this.repos.deleteRepoGroup(groupId);
  }

  // --- Delegated Jobs, Schedules & Maintenance ---
  createJob(input: Parameters<JobsStore['createJob']>[0]): JobRow {
    return this.jobs.createJob(input);
  }
  updateJobProgress(jobId: string, patch: Parameters<JobsStore['updateJobProgress']>[1]): JobRow | null {
    return this.jobs.updateJobProgress(jobId, patch);
  }
  getJob(jobId: string): JobRow | null {
    return this.jobs.getJob(jobId);
  }
  listJobs(limit = 50): JobRow[] {
    return this.jobs.listJobs(limit);
  }
  listJobSummaries(limit = 50): JobRow[] {
    return this.jobs.listJobSummaries(limit);
  }
  reconcileZombieJobs(): number {
    return this.jobs.reconcileZombieJobs();
  }
  findActiveDuplicateJob(repoId: string, target: string, prNumber?: number | null): JobRow | null {
    return this.jobs.findActiveDuplicateJob(repoId, target, prNumber);
  }
  clearCompletedJobs(): number {
    return this.jobs.clearCompletedJobs();
  }
  getRepoSchedule(repoId: string): RepoScheduleRecord | null {
    return this.jobs.getRepoSchedule(repoId);
  }
  listRepoSchedules(): RepoScheduleRecord[] {
    return this.jobs.listRepoSchedules();
  }
  upsertRepoSchedule(input: Parameters<JobsStore['upsertRepoSchedule']>[0]): RepoScheduleRecord {
    return this.jobs.upsertRepoSchedule(input);
  }
  exportSanitizedBackup() {
    return this.jobs.exportSanitizedBackup((limit) => this.listSeoGeoRuns(limit));
  }
  importSanitizedBackup(backup: Parameters<JobsStore['importSanitizedBackup']>[0]) {
    return this.jobs.importSanitizedBackup(backup);
  }
  getApiCache<T = unknown>(cacheKey: string): T | null {
    return this.jobs.getApiCache<T>(cacheKey);
  }
  setApiCache(cacheKey: string, payload: unknown, ttlMs = 86_400_000): void {
    this.jobs.setApiCache(cacheKey, payload, ttlMs);
  }
  getStorageHealth() {
    return this.jobs.getStorageHealth();
  }
  optimizeDatabase() {
    return this.jobs.optimizeDatabase();
  }
  pruneOldJobs(keepLast = 50): number {
    return this.jobs.pruneOldJobs(keepLast);
  }
  clearApiCache(): number {
    return this.jobs.clearApiCache();
  }
  purgeScanHistory() {
    return this.jobs.purgeScanHistory();
  }
  factoryReset(): void {
    this.jobs.factoryReset();
  }
  getCompletedCheckpoints(repoId: string, mode: string, auditDepth: string): ScanCheckpointRecord[] {
    return this.jobs.getCompletedCheckpoints(repoId, mode, auditDepth);
  }
  upsertScanCheckpoint(cp: Parameters<JobsStore['upsertScanCheckpoint']>[0]): void {
    this.jobs.upsertScanCheckpoint(cp);
  }
  clearScanCheckpoints(repoId: string, mode?: string, auditDepth?: string): number {
    return this.jobs.clearScanCheckpoints(repoId, mode, auditDepth);
  }

  // --- Delegated Findings, AST, Slices, Trends & Vectors ---
  getFileCacheMap(repoId: string): Map<string, string> {
    return this.findings.getFileCacheMap(repoId);
  }
  replaceFileAst(repoId: string, file: string, fileSha: string, language: string, nodes: AstNodeRecord[], edges: AstEdgeRecord[]): void {
    this.findings.replaceFileAst(repoId, file, fileSha, language, nodes, edges);
  }
  removeFileAst(repoId: string, file: string): void {
    this.findings.removeFileAst(repoId, file);
  }
  getAstNodesForRepo(repoId: string): AstNodeRecord[] {
    return this.findings.getAstNodesForRepo(repoId);
  }
  getAstEdgesForRepo(repoId: string): AstEdgeRecord[] {
    return this.findings.getAstEdgesForRepo(repoId);
  }
  saveFindings(jobId: string, repoId: string, findings: ReviewFinding[]): void {
    this.findings.saveFindings(jobId, repoId, findings);
  }
  saveFindingsAsync(jobId: string, repoId: string, findings: ReviewFinding[]): Promise<void> {
    return this.findings.saveFindingsAsync(jobId, repoId, findings);
  }
  getFindingsByJob(jobId: string): ReviewFinding[] {
    return this.findings.getFindingsByJob(jobId);
  }
  listFindingsForRepo(repoId: string, limit = 120): ReviewFinding[] {
    return this.findings.listFindingsForRepo(repoId, limit);
  }
  getFinding(findingId: string): (ReviewFinding & { jobId: string; repoId: string }) | null {
    return this.findings.getFinding(findingId);
  }
  updateFindingStatus(findingId: string, status: FindingStatus): void {
    this.findings.updateFindingStatus(findingId, status);
  }
  upsertSlice(slice: Omit<SliceRecord, 'updatedAt'>): SliceRecord {
    return this.findings.upsertSlice(slice);
  }
  listSlices(repoId: string, jobId?: string): SliceRecord[] {
    return this.findings.listSlices(repoId, jobId);
  }
  recordPulseScore(input: Parameters<FindingsStore['recordPulseScore']>[0]): PulseHistoryRecord {
    return this.findings.recordPulseScore(input);
  }
  listPulseHistory(repoId: string, limit = 30): PulseHistoryRecord[] {
    return this.findings.listPulseHistory(repoId, limit);
  }
  getSecurityTrends(repoId: string, days = 90): SecurityTrendsReport {
    return this.findings.getSecurityTrends(repoId, days);
  }
  upsertCodeChunkEmbedding(input: Parameters<FindingsStore['upsertCodeChunkEmbedding']>[0]): void {
    this.findings.upsertCodeChunkEmbedding(input);
  }
  searchSimilarCodeChunks(repoId: string, queryVec: Float32Array, limit = 10) {
    return this.findings.searchSimilarCodeChunks(repoId, queryVec, limit);
  }
  upsertBrainMemoryEmbedding(input: Parameters<FindingsStore['upsertBrainMemoryEmbedding']>[0]): void {
    this.findings.upsertBrainMemoryEmbedding(input);
  }
  searchSimilarBrainEntries(repoId: string, queryVec: Float32Array, limit = 10) {
    return this.findings.searchSimilarBrainEntries(repoId, queryVec, limit);
  }

  // --- Delegated PR Feedback, Patches, Output Rules & SEO/GEO ---
  savePatchAttempt(attempt: Omit<PatchAttemptRecord, 'createdAt' | 'revalidatedAt'>): PatchAttemptRecord {
    return this.prFeedback.savePatchAttempt(attempt);
  }
  updatePatchAttemptStatus(id: string, status: PatchAttemptRecord['status'], prUrl?: string): void {
    this.prFeedback.updatePatchAttemptStatus(id, status, prUrl);
  }
  listPatchAttempts(repoId?: string): PatchAttemptRecord[] {
    return this.prFeedback.listPatchAttempts(repoId);
  }
  upsertOutputRule(rule: Omit<OutputRuleRecord, 'updatedAt'>): OutputRuleRecord {
    return this.prFeedback.upsertOutputRule(rule);
  }
  getOutputRuleForRepo(repoId: string | null): OutputRuleRecord | null {
    return this.prFeedback.getOutputRuleForRepo(repoId);
  }
  upsertPrThread(thread: Omit<PrThreadRecord, 'updatedAt'>): PrThreadRecord {
    return this.prFeedback.upsertPrThread(thread);
  }
  listPrThreads(repoId: string, prNumber: number): PrThreadRecord[] {
    return this.prFeedback.listPrThreads(repoId, prNumber);
  }
  getPrReviewCheckpoint(repoId: string, prNumber: number): PrReviewCheckpointRecord | null {
    return this.prFeedback.getPrReviewCheckpoint(repoId, prNumber);
  }
  upsertPrReviewCheckpoint(input: Parameters<PrFeedbackStore['upsertPrReviewCheckpoint']>[0]): PrReviewCheckpointRecord {
    return this.prFeedback.upsertPrReviewCheckpoint(input);
  }
  saveSeoGeoRun(input: Parameters<PrFeedbackStore['saveSeoGeoRun']>[0]): SeoGeoRunRecord {
    return this.prFeedback.saveSeoGeoRun(input);
  }
  getSeoGeoRun(id: string): SeoGeoRunRecord | null {
    return this.prFeedback.getSeoGeoRun(id);
  }
  listSeoGeoRuns(limit = 30, repoId?: string | null): SeoGeoRunSummary[] {
    return this.prFeedback.listSeoGeoRuns(limit, repoId);
  }
  recordPrRuleFeedback(input: Parameters<PrFeedbackStore['recordPrRuleFeedback']>[0]): PrRuleFeedbackRecord {
    return this.prFeedback.recordPrRuleFeedback(input);
  }
  getRepoRuleFeedback(repoId: string, ruleId: string): PrRuleFeedbackRecord | null {
    return this.prFeedback.getRepoRuleFeedback(repoId, ruleId);
  }
  listRepoRuleFeedback(repoId: string): PrRuleFeedbackRecord[] {
    return this.prFeedback.listRepoRuleFeedback(repoId);
  }
  recordPolicyOverride(input: Parameters<PrFeedbackStore['recordPolicyOverride']>[0]): PolicyOverrideAuditRecord {
    return this.prFeedback.recordPolicyOverride(input);
  }
  listPolicyOverrideAuditLog(limit = 100, repoId?: string | null): PolicyOverrideAuditRecord[] {
    return this.prFeedback.listPolicyOverrideAuditLog(limit, repoId);
  }
  verifyOverrideAuditLogIntegrity() {
    return this.prFeedback.verifyOverrideAuditLogIntegrity();
  }
}
