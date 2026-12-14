import crypto from 'node:crypto';
import fs from 'node:fs';
import type { ReviewFinding, ReviewOutput } from '../types/review.js';
import { maskSecrets } from '../utils/platform.js';
import type { ReposStore } from './repos-store.js';
import {
  maskSecretsDeep,
  type DbStoreContext,
  type JobRow,
  type OutputRuleRecord,
  type PulseHistoryRecord,
  type RepoRecord,
  type RepoScheduleRecord,
  type ScanCheckpointRecord,
  type SeoGeoRunSummary
} from './store-types.js';

export class JobsStore {
  constructor(
    private readonly ctx: DbStoreContext,
    private readonly reposStore: ReposStore
  ) {}

  createJob(input: {
    id?: string;
    repoId: string;
    target: string;
    mode: string;
    baseRef?: string;
    headRef?: string;
    prNumber?: number;
  }): JobRow {
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    return this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO jobs (id, repo_id, target, mode, status, progress, base_ref, head_ref, pr_number, created_at)
           VALUES (?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)`
        )
        .run(id, input.repoId, input.target, input.mode, input.baseRef ?? null, input.headRef ?? null, input.prNumber ?? null, now);
      return this.getJob(id)!;
    });
  }

  updateJobProgress(
    jobId: string,
    patch: {
      status?: JobRow['status'];
      progress?: number;
      currentStep?: string | null;
      verdict?: string | null;
      mergeGatePassed?: boolean | null;
      summary?: string | null;
      result?: ReviewOutput | null;
      tokensUsed?: number;
      estimatedCostUsd?: number;
      errorMessage?: string | null;
    }
  ): JobRow | null {
    const existing = this.getJob(jobId);
    if (!existing) return null;

    const now = new Date().toISOString();
    const nextStatus = patch.status ?? existing.status;
    const startedAt = existing.startedAt ?? (nextStatus === 'running' ? now : null);
    const completedAt =
      nextStatus === 'completed' || nextStatus === 'failed' || nextStatus === 'cancelled'
        ? existing.completedAt ?? now
        : null;

    const safeSummary = patch.summary !== undefined ? (patch.summary ? maskSecrets(patch.summary) : null) : existing.summary;
    const safeError = patch.errorMessage !== undefined ? (patch.errorMessage ? maskSecrets(patch.errorMessage) : null) : existing.errorMessage;
    const resultJson =
      patch.result !== undefined
        ? patch.result
          ? JSON.stringify(maskSecretsDeep(patch.result))
          : null
        : existing.resultJson
          ? JSON.stringify(maskSecretsDeep(existing.resultJson))
          : null;

    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `UPDATE jobs SET
            status = ?, progress = ?, current_step = ?, verdict = ?, merge_gate_passed = ?,
            summary = ?, result_json = ?, tokens_used = ?, estimated_cost_usd = ?,
            error_message = ?, started_at = ?, completed_at = ?
           WHERE id = ?`
        )
        .run(
          nextStatus,
          patch.progress ?? existing.progress,
          patch.currentStep !== undefined ? patch.currentStep : existing.currentStep,
          patch.verdict !== undefined ? patch.verdict : existing.verdict,
          patch.mergeGatePassed !== undefined
            ? patch.mergeGatePassed === null
              ? null
              : patch.mergeGatePassed
                ? 1
                : 0
            : existing.mergeGatePassed === null
              ? null
              : existing.mergeGatePassed
                ? 1
                : 0,
          safeSummary,
          resultJson,
          patch.tokensUsed ?? existing.tokensUsed,
          patch.estimatedCostUsd ?? existing.estimatedCostUsd,
          safeError,
          startedAt,
          completedAt,
          jobId
        );
    });

    return this.getJob(jobId);
  }

  getJob(jobId: string): JobRow | null {
    const row = this.ctx.db
      .prepare(
        `SELECT j.*, r.name AS repo_name
         FROM jobs j
         LEFT JOIN repos r ON r.id = j.repo_id
         WHERE j.id = ?`
      )
      .get(jobId) as Record<string, unknown> | undefined;
    return row ? this.mapJob(row) : null;
  }

  listJobs(limit = 50): JobRow[] {
    const rows = this.ctx.db
      .prepare(
        `SELECT j.*, r.name AS repo_name
         FROM jobs j
         LEFT JOIN repos r ON r.id = j.repo_id
         ORDER BY j.created_at DESC LIMIT ?`
      )
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapJob(r));
  }

  listJobSummaries(limit = 50): JobRow[] {
    const rows = this.ctx.db
      .prepare(
        `SELECT j.id, j.repo_id, r.name AS repo_name, j.target, j.mode, j.status, j.progress, j.current_step,
                j.base_ref, j.head_ref, j.pr_number, j.verdict, j.merge_gate_passed, j.summary,
                NULL AS result_json, j.tokens_used, j.estimated_cost_usd,
                j.error_message, j.created_at, j.started_at, j.completed_at
         FROM jobs j
         LEFT JOIN repos r ON r.id = j.repo_id
         ORDER BY j.created_at DESC LIMIT ?`
      )
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapJob(r));
  }

  reconcileZombieJobs(): number {
    const now = new Date().toISOString();
    const info = this.ctx.db
      .prepare(
        `UPDATE jobs
         SET status = 'cancelled',
             current_step = 'Interrupted when app closed — click Retry or Clear',
             completed_at = COALESCE(completed_at, ?)
         WHERE status IN ('running', 'queued')`
      )
      .run(now);
    return Number(info.changes ?? 0);
  }

  findActiveDuplicateJob(repoId: string, target: string, prNumber?: number | null): JobRow | null {
    const row = this.ctx.db
      .prepare(
        `SELECT j.*, r.name AS repo_name
         FROM jobs j
         LEFT JOIN repos r ON r.id = j.repo_id
         WHERE j.repo_id = ?
           AND j.target = ?
           AND COALESCE(j.pr_number, -1) = ?
           AND j.status IN ('running', 'queued')
         ORDER BY j.created_at DESC
         LIMIT 1`
      )
      .get(repoId, target, prNumber ?? -1) as Record<string, unknown> | undefined;
    return row ? this.mapJob(row) : null;
  }

  clearCompletedJobs(): number {
    return this.ctx.withWriteRetry(() => {
      const info = this.ctx.db
        .prepare(`DELETE FROM jobs WHERE status IN ('completed', 'failed', 'cancelled')`)
        .run();
      return Number(info.changes ?? 0);
    });
  }

  private mapJob(row: Record<string, unknown>): JobRow {
    return {
      id: String(row.id),
      repoId: String(row.repo_id),
      ...(row.repo_name ? { repoName: String(row.repo_name) } : {}),
      target: String(row.target),
      mode: String(row.mode),
      status: row.status as JobRow['status'],
      progress: Number(row.progress),
      currentStep: row.current_step ? String(row.current_step) : null,
      baseRef: row.base_ref ? String(row.base_ref) : null,
      headRef: row.head_ref ? String(row.head_ref) : null,
      prNumber: row.pr_number !== null && row.pr_number !== undefined ? Number(row.pr_number) : null,
      verdict: row.verdict ? String(row.verdict) : null,
      mergeGatePassed:
        row.merge_gate_passed !== null && row.merge_gate_passed !== undefined
          ? Number(row.merge_gate_passed) === 1
          : null,
      summary: row.summary ? String(row.summary) : null,
      resultJson: (() => {
        if (!row.result_json) return null;
        try {
          return JSON.parse(String(row.result_json)) as ReviewOutput;
        } catch {
          return null;
        }
      })(),
      tokensUsed: Number(row.tokens_used ?? 0),
      estimatedCostUsd: Number(row.estimated_cost_usd ?? 0),
      errorMessage: row.error_message ? String(row.error_message) : null,
      createdAt: String(row.created_at),
      startedAt: row.started_at ? String(row.started_at) : null,
      completedAt: row.completed_at ? String(row.completed_at) : null
    };
  }

  getRepoSchedule(repoId: string): RepoScheduleRecord | null {
    const r = this.ctx.db.prepare('SELECT * FROM repo_schedules WHERE repo_id = ?').get(repoId) as
      | Record<string, unknown>
      | undefined;
    if (!r) return null;
    return {
      repoId: String(r.repo_id),
      watchEnabled: Boolean(r.watch_enabled),
      intervalMinutes: Number(r.interval_minutes ?? 0),
      cronExpr: r.cron_expr ? String(r.cron_expr) : null,
      paused: Boolean(r.paused),
      lastRunAt: r.last_run_at ? String(r.last_run_at) : null,
      nextRunAt: r.next_run_at ? String(r.next_run_at) : null,
      updatedAt: String(r.updated_at)
    };
  }

  listRepoSchedules(): RepoScheduleRecord[] {
    const rows = this.ctx.db.prepare('SELECT * FROM repo_schedules').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      repoId: String(r.repo_id),
      watchEnabled: Boolean(r.watch_enabled),
      intervalMinutes: Number(r.interval_minutes ?? 0),
      cronExpr: r.cron_expr ? String(r.cron_expr) : null,
      paused: Boolean(r.paused),
      lastRunAt: r.last_run_at ? String(r.last_run_at) : null,
      nextRunAt: r.next_run_at ? String(r.next_run_at) : null,
      updatedAt: String(r.updated_at)
    }));
  }

  upsertRepoSchedule(input: {
    repoId: string;
    watchEnabled?: boolean;
    intervalMinutes?: number;
    cronExpr?: string | null;
    paused?: boolean;
    lastRunAt?: string | null;
    nextRunAt?: string | null;
  }): RepoScheduleRecord {
    const prev = this.getRepoSchedule(input.repoId);
    const now = new Date().toISOString();
    const watch = input.watchEnabled !== undefined ? input.watchEnabled : (prev?.watchEnabled ?? false);
    const interval = input.intervalMinutes !== undefined ? Math.max(0, Math.round(input.intervalMinutes)) : (prev?.intervalMinutes ?? 0);
    const cron = input.cronExpr !== undefined ? input.cronExpr : (prev?.cronExpr ?? null);
    const paused = input.paused !== undefined ? input.paused : (prev?.paused ?? false);
    const lastRun = input.lastRunAt !== undefined ? input.lastRunAt : (prev?.lastRunAt ?? null);
    const nextRun =
      input.nextRunAt !== undefined
        ? input.nextRunAt
        : interval > 0 && !paused
          ? new Date(Date.now() + interval * 60_000).toISOString()
          : (prev?.nextRunAt ?? null);

    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO repo_schedules (repo_id, watch_enabled, interval_minutes, cron_expr, paused, last_run_at, next_run_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(repo_id) DO UPDATE SET
             watch_enabled = excluded.watch_enabled,
             interval_minutes = excluded.interval_minutes,
             cron_expr = excluded.cron_expr,
             paused = excluded.paused,
             last_run_at = excluded.last_run_at,
             next_run_at = excluded.next_run_at,
             updated_at = excluded.updated_at`
        )
        .run(input.repoId, watch ? 1 : 0, interval, cron, paused ? 1 : 0, lastRun, nextRun, now);
    });
    return this.getRepoSchedule(input.repoId)!;
  }

  exportSanitizedBackup(listSeoRunsFn: (limit?: number) => SeoGeoRunSummary[]): {
    schemaVersion: string;
    exportedAt: string;
    repos: RepoRecord[];
    settings: Array<{ key: string; value: unknown }>;
    outputRules: OutputRuleRecord[];
    schedules: RepoScheduleRecord[];
    pulseHistory: PulseHistoryRecord[];
    seoGeoRuns: SeoGeoRunSummary[];
  } {
    try {
      this.ctx.db.exec('PRAGMA wal_checkpoint(PASSIVE)');
    } catch {
      // Ignore in-memory or non-WAL checkpoints
    }
    const secretKeyRe = /(token|secret|password|api_?key|pat|credential)/i;
    const rawSettings = this.ctx.db.prepare('SELECT key, value_json FROM settings').all() as Array<{
      key: string;
      value_json: string;
    }>;
    const cleanSettings = rawSettings
      .filter((s) => !secretKeyRe.test(s.key))
      .map((s) => {
        let val: unknown = null;
        try {
          val = JSON.parse(s.value_json);
        } catch {
          val = s.value_json;
        }
        return { key: s.key, value: maskSecretsDeep(val) };
      });
    const outputRules = this.ctx.db.prepare('SELECT * FROM output_rules').all() as Array<Record<string, unknown>>;
    const pulseRows = this.ctx.db.prepare('SELECT * FROM pulse_history ORDER BY created_at DESC LIMIT 200').all() as Array<
      Record<string, unknown>
    >;
    return {
      schemaVersion: '3.4.1',
      exportedAt: new Date().toISOString(),
      repos: maskSecretsDeep(this.reposStore.listRepos()),
      settings: cleanSettings,
      outputRules: outputRules.map((r) => ({
        id: String(r.id),
        repoId: r.repo_id ? String(r.repo_id) : null,
        exportDir: String(r.export_dir),
        filenameTemplate: String(r.filename_template),
        autoSave: Boolean(r.auto_save),
        postGithubComments: Boolean(r.post_github_comments),
        commentPolicy: r.comment_policy === 'fresh_per_commit' ? 'fresh_per_commit' : 'update_summary',
        minSeverity: (r.min_severity as OutputRuleRecord['minSeverity']) || 'low',
        updatedAt: String(r.updated_at)
      })),
      schedules: this.listRepoSchedules(),
      pulseHistory: pulseRows.map((p) => ({
        id: String(p.id),
        repoId: String(p.repo_id),
        jobId: p.job_id ? String(p.job_id) : null,
        pulseScore: Number(p.pulse_score ?? 100),
        criticalCount: Number(p.critical_count ?? 0),
        highCount: Number(p.high_count ?? 0),
        mediumCount: Number(p.medium_count ?? 0),
        lowCount: Number(p.low_count ?? 0),
        totalFindings: Number(p.total_findings ?? 0),
        createdAt: String(p.created_at)
      })),
      seoGeoRuns: listSeoRunsFn(50)
    };
  }

  importSanitizedBackup(backup: {
    repos?: Array<{ name: string; localPath?: string | null; githubOwner?: string | null; githubRepo?: string | null; defaultBranch?: string }>;
    settings?: Array<{ key: string; value: unknown }>;
    outputRules?: Array<{ repoId?: string | null; exportDir: string; filenameTemplate?: string; autoSave?: boolean; postGithubComments?: boolean; commentPolicy?: 'update_summary' | 'fresh_per_commit' }>;
  }): { restoredRepos: number; restoredSettings: number; restoredRules: number } {
    const secretKeyRe = /(token|secret|password|api_?key|pat|credential)/i;
    let restoredRepos = 0;
    let restoredSettings = 0;
    let restoredRules = 0;

    for (const r of backup.repos ?? []) {
      if (!r?.name) continue;
      this.reposStore.upsertRepo({
        name: r.name,
        localPath: r.localPath ?? null,
        githubOwner: r.githubOwner ?? null,
        githubRepo: r.githubRepo ?? null,
        defaultBranch: r.defaultBranch ?? 'main'
      });
      restoredRepos++;
    }
    const now = new Date().toISOString();
    for (const s of backup.settings ?? []) {
      if (!s?.key || secretKeyRe.test(s.key)) continue;
      this.ctx.db
        .prepare('INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at')
        .run(s.key, JSON.stringify(s.value ?? null), now);
      restoredSettings++;
    }
    for (const rule of backup.outputRules ?? []) {
      if (!rule?.exportDir) continue;
      this.ctx.db
        .prepare(
          `INSERT INTO output_rules (id, repo_id, export_dir, filename_template, auto_save, post_github_comments, comment_policy, min_severity, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'low', ?)
           ON CONFLICT(id) DO UPDATE SET export_dir = excluded.export_dir, filename_template = excluded.filename_template, auto_save = excluded.auto_save, post_github_comments = excluded.post_github_comments, comment_policy = excluded.comment_policy, updated_at = excluded.updated_at`
        )
        .run(
          `rule-${rule.repoId || 'default'}`,
          rule.repoId ?? null,
          rule.exportDir,
          rule.filenameTemplate || '{repo}-{branch}-{date}-{mode}.md',
          rule.autoSave ? 1 : 0,
          rule.postGithubComments === false ? 0 : 1,
          rule.commentPolicy === 'fresh_per_commit' ? 'fresh_per_commit' : 'update_summary',
          now
        );
      restoredRules++;
    }
    return { restoredRepos, restoredSettings, restoredRules };
  }

  getApiCache<T = unknown>(cacheKey: string): T | null {
    try {
      const now = Date.now();
      const row = this.ctx.db
        .prepare('SELECT payload_json, expires_at FROM api_cache WHERE cache_key = ?')
        .get(cacheKey) as { payload_json?: string; expires_at?: number } | undefined;
      if (!row || !row.payload_json || Number(row.expires_at ?? 0) <= now) {
        if (row) {
          this.ctx.db.prepare('DELETE FROM api_cache WHERE cache_key = ?').run(cacheKey);
        }
        return null;
      }
      return JSON.parse(row.payload_json) as T;
    } catch {
      return null;
    }
  }

  setApiCache(cacheKey: string, payload: unknown, ttlMs = 86_400_000): void {
    try {
      const now = Date.now();
      const expiresAt = now + ttlMs;
      this.ctx.db
        .prepare(
          `INSERT INTO api_cache (cache_key, payload_json, expires_at, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(cache_key) DO UPDATE SET
             payload_json = excluded.payload_json,
             expires_at = excluded.expires_at,
             updated_at = excluded.updated_at`
        )
        .run(cacheKey, JSON.stringify(payload), expiresAt, new Date(now).toISOString());
    } catch {
      // Cache write failure is non-fatal
    }
  }

  getStorageHealth(): {
    dbSizeBytes: number;
    dbSizeMb: number;
    jobsCount: number;
    findingsCount: number;
    reposCount: number;
    cacheEntriesCount: number;
  } {
    let dbSizeBytes = 0;
    if (this.ctx.dbPath !== ':memory:') {
      try {
        dbSizeBytes = fs.statSync(this.ctx.dbPath).size;
      } catch {
        dbSizeBytes = 0;
      }
    }
    const countOf = (table: 'jobs' | 'findings' | 'repos' | 'api_cache'): number => {
      let r: { c?: number } | undefined;
      switch (table) {
        case 'jobs':
          r = this.ctx.db.prepare('SELECT COUNT(*) AS c FROM jobs').get() as { c?: number } | undefined;
          break;
        case 'findings':
          r = this.ctx.db.prepare('SELECT COUNT(*) AS c FROM findings').get() as { c?: number } | undefined;
          break;
        case 'repos':
          r = this.ctx.db.prepare('SELECT COUNT(*) AS c FROM repos').get() as { c?: number } | undefined;
          break;
        case 'api_cache':
          r = this.ctx.db.prepare('SELECT COUNT(*) AS c FROM api_cache').get() as { c?: number } | undefined;
          break;
      }
      return Number(r?.c ?? 0);
    };
    return {
      dbSizeBytes,
      dbSizeMb: Number((dbSizeBytes / (1024 * 1024)).toFixed(2)),
      jobsCount: countOf('jobs'),
      findingsCount: countOf('findings'),
      reposCount: countOf('repos'),
      cacheEntriesCount: countOf('api_cache')
    };
  }

  optimizeDatabase(): { ok: boolean; beforeBytes: number; afterBytes: number; error?: string } {
    const beforeBytes = this.getStorageHealth().dbSizeBytes;
    try {
      this.ctx.withWriteRetry(() => {
        this.ctx.db.prepare('DELETE FROM api_cache WHERE expires_at <= ?').run(Date.now());
        if (this.ctx.dbPath !== ':memory:') {
          this.ctx.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
          this.ctx.db.exec('VACUUM;');
        }
      });
      const afterBytes = this.getStorageHealth().dbSizeBytes;
      return { ok: true, beforeBytes, afterBytes };
    } catch (err) {
      const afterBytes = this.getStorageHealth().dbSizeBytes;
      return {
        ok: false,
        beforeBytes,
        afterBytes,
        error: err instanceof Error ? err.message : String(err)
      };
    }
  }

  pruneOldJobs(keepLast = 50): number {
    const safeKeep = Math.max(0, Math.min(5000, Math.round(keepLast)));
    return this.ctx.withWriteRetry(() => {
      const rows = this.ctx.db
        .prepare(
          `SELECT id FROM jobs
           WHERE status IN ('completed', 'failed', 'cancelled')
           ORDER BY created_at DESC
           LIMIT -1 OFFSET ?`
        )
        .all(safeKeep) as Array<{ id?: string }>;
      if (rows.length === 0) return 0;
      const del = this.ctx.db.prepare('DELETE FROM jobs WHERE id = ?');
      let deleted = 0;
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        for (const r of rows) {
          if (r.id) {
            del.run(r.id);
            deleted++;
          }
        }
        this.ctx.db.exec('COMMIT');
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
      return deleted;
    });
  }

  clearApiCache(): number {
    return this.ctx.withWriteRetry(() => {
      const info = this.ctx.db.prepare('DELETE FROM api_cache').run();
      return Number(info.changes ?? 0);
    });
  }

  purgeScanHistory(): { removedJobs: number; compactOk: boolean; compactError?: string } {
    const removedJobs = this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        const info = this.ctx.db.prepare("DELETE FROM jobs WHERE status IN ('completed', 'failed', 'cancelled')").run();
        this.ctx.db.prepare('DELETE FROM scan_checkpoints').run();
        this.ctx.db.prepare('DELETE FROM pr_review_checkpoints').run();
        this.ctx.db.exec('COMMIT');
        return Number(info.changes ?? 0);
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
    });
    const opt = this.optimizeDatabase();
    return { removedJobs, compactOk: opt.ok, ...(opt.error ? { compactError: opt.error } : {}) };
  }

  factoryReset(): void {
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        this.ctx.db.exec(
          `DELETE FROM patch_attempts;
           DELETE FROM findings;
           DELETE FROM jobs;
           DELETE FROM slices;
           DELETE FROM file_index_cache;
           DELETE FROM scan_checkpoints;
           DELETE FROM pr_review_checkpoints;
           DELETE FROM pr_rule_feedback;
           DELETE FROM pr_threads;
           DELETE FROM output_rules;
           DELETE FROM pulse_history;
           DELETE FROM seo_geo_runs;
           DELETE FROM repo_schedules;
           DELETE FROM repo_group_members;
           DELETE FROM repo_groups;
           DELETE FROM ast_edges;
           DELETE FROM ast_nodes;
           DELETE FROM repos;
           DELETE FROM api_cache;
           DELETE FROM settings;`
        );
        this.ctx.db.exec('COMMIT;');
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
      try {
        this.ctx.db.exec('DELETE FROM project_brain_entries; DELETE FROM project_brain_fts;');
      } catch {
        // Optional lazy ProjectBrain / FTS5 tables may not exist yet
      }
    });
    this.optimizeDatabase();
  }

  getCompletedCheckpoints(repoId: string, mode: string, auditDepth: string): ScanCheckpointRecord[] {
    const rows = this.ctx.db
      .prepare(
        `SELECT id, repo_id, job_id, mode, audit_depth, chunk_key, file_path, start_line, end_line, status, findings_json, tokens_used, updated_at
         FROM scan_checkpoints
         WHERE repo_id = ? AND mode = ? AND audit_depth = ? AND status = 'completed'
         ORDER BY updated_at ASC`
      )
      .all(repoId, mode, auditDepth) as Array<Record<string, unknown>>;
    return rows.map((r) => {
      let findings: ReviewFinding[] = [];
      try {
        findings = JSON.parse(String(r.findings_json || '[]')) as ReviewFinding[];
      } catch {
        findings = [];
      }
      return {
        id: String(r.id),
        repoId: String(r.repo_id),
        jobId: r.job_id ? String(r.job_id) : null,
        mode: String(r.mode),
        auditDepth: String(r.audit_depth),
        chunkKey: String(r.chunk_key),
        filePath: String(r.file_path),
        startLine: Number(r.start_line ?? 1),
        endLine: Number(r.end_line ?? 1),
        status: String(r.status),
        findings,
        tokensUsed: Number(r.tokens_used ?? 0),
        updatedAt: String(r.updated_at)
      };
    });
  }

  upsertScanCheckpoint(cp: {
    repoId: string;
    jobId?: string | null;
    mode: string;
    auditDepth: string;
    chunkKey: string;
    filePath: string;
    startLine: number;
    endLine: number;
    findings: ReviewFinding[];
    tokensUsed?: number;
  }): void {
    const now = new Date().toISOString();
    const id = `cp-${crypto.createHash('sha1').update(`${cp.repoId}:${cp.mode}:${cp.auditDepth}:${cp.chunkKey}`).digest('hex').slice(0, 14)}`;
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO scan_checkpoints (id, repo_id, job_id, mode, audit_depth, chunk_key, file_path, start_line, end_line, status, findings_json, tokens_used, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?)
           ON CONFLICT(repo_id, mode, audit_depth, chunk_key) DO UPDATE SET
             job_id = excluded.job_id,
             findings_json = excluded.findings_json,
             tokens_used = excluded.tokens_used,
             status = 'completed',
             updated_at = excluded.updated_at`
        )
        .run(
          id,
          cp.repoId,
          cp.jobId ?? null,
          cp.mode,
          cp.auditDepth,
          cp.chunkKey,
          cp.filePath,
          Math.max(1, cp.startLine),
          Math.max(1, cp.endLine),
          JSON.stringify(cp.findings),
          Math.max(0, Math.round(cp.tokensUsed ?? 0)),
          now
        );
    });
  }

  clearScanCheckpoints(repoId: string, mode?: string, auditDepth?: string): number {
    if (mode && auditDepth) {
      const info = this.ctx.db
        .prepare('DELETE FROM scan_checkpoints WHERE repo_id = ? AND mode = ? AND audit_depth = ?')
        .run(repoId, mode, auditDepth);
      return Number(info.changes ?? 0);
    }
    const info = this.ctx.db.prepare('DELETE FROM scan_checkpoints WHERE repo_id = ?').run(repoId);
    return Number(info.changes ?? 0);
  }
}
