import crypto from 'node:crypto';
import { maskSecrets } from '../utils/platform.js';
import type {
  DbStoreContext,
  OutputRuleRecord,
  PatchAttemptRecord,
  PolicyOverrideAuditRecord,
  PrReviewCheckpointRecord,
  PrRuleFeedbackRecord,
  PrRuleFeedbackSignal,
  PrThreadRecord,
  SeoGeoRunRecord,
  SeoGeoRunSummary
} from './store-types.js';

export class PrFeedbackStore {
  constructor(private readonly ctx: DbStoreContext) {}

  savePatchAttempt(attempt: Omit<PatchAttemptRecord, 'createdAt' | 'revalidatedAt'>): PatchAttemptRecord {
    const now = new Date().toISOString();
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT OR REPLACE INTO patch_attempts
           (id, finding_id, repo_id, worktree_path, branch_name, diff_patch, checks_passed, checks_output, status, pr_url, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          attempt.id,
          attempt.findingId,
          attempt.repoId,
          attempt.worktreePath,
          attempt.branchName,
          maskSecrets(attempt.diffPatch),
          attempt.checksPassed ? 1 : 0,
          attempt.checksOutput ? maskSecrets(attempt.checksOutput) : null,
          attempt.status,
          attempt.prUrl ?? null,
          now
        );
    });
    return { ...attempt, createdAt: now, revalidatedAt: null };
  }

  updatePatchAttemptStatus(id: string, status: PatchAttemptRecord['status'], prUrl?: string): void {
    const now = new Date().toISOString();
    this.ctx.db
      .prepare('UPDATE patch_attempts SET status = ?, pr_url = COALESCE(?, pr_url), revalidated_at = ? WHERE id = ?')
      .run(status, prUrl ?? null, now, id);
  }

  listPatchAttempts(repoId?: string): PatchAttemptRecord[] {
    const rows = repoId
      ? (this.ctx.db.prepare('SELECT * FROM patch_attempts WHERE repo_id = ? ORDER BY created_at DESC').all(repoId) as Array<Record<string, unknown>>)
      : (this.ctx.db.prepare('SELECT * FROM patch_attempts ORDER BY created_at DESC').all() as Array<Record<string, unknown>>);
    return rows.map((r) => ({
      id: String(r.id),
      findingId: String(r.finding_id),
      repoId: String(r.repo_id),
      worktreePath: String(r.worktree_path),
      branchName: String(r.branch_name),
      diffPatch: String(r.diff_patch),
      checksPassed: Number(r.checks_passed) === 1,
      checksOutput: r.checks_output ? String(r.checks_output) : null,
      status: r.status as PatchAttemptRecord['status'],
      prUrl: r.pr_url ? String(r.pr_url) : null,
      createdAt: String(r.created_at),
      revalidatedAt: r.revalidated_at ? String(r.revalidated_at) : null
    }));
  }

  upsertOutputRule(rule: Omit<OutputRuleRecord, 'updatedAt'>): OutputRuleRecord {
    const now = new Date().toISOString();
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO output_rules (id, repo_id, export_dir, filename_template, auto_save, post_github_comments, comment_policy, min_severity, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             export_dir = excluded.export_dir, filename_template = excluded.filename_template,
             auto_save = excluded.auto_save, post_github_comments = excluded.post_github_comments,
             comment_policy = excluded.comment_policy, min_severity = excluded.min_severity, updated_at = excluded.updated_at`
        )
        .run(
          rule.id,
          rule.repoId,
          rule.exportDir,
          rule.filenameTemplate,
          rule.autoSave ? 1 : 0,
          rule.postGithubComments ? 1 : 0,
          rule.commentPolicy,
          rule.minSeverity,
          now
        );
    });
    return { ...rule, updatedAt: now };
  }

  getOutputRuleForRepo(repoId: string | null): OutputRuleRecord | null {
    const row = repoId
      ? (this.ctx.db.prepare('SELECT * FROM output_rules WHERE repo_id = ?').get(repoId) as Record<string, unknown> | undefined)
      : undefined;
    const fallback = row ?? (this.ctx.db.prepare('SELECT * FROM output_rules WHERE repo_id IS NULL').get() as Record<string, unknown> | undefined);
    if (!fallback) return null;
    return {
      id: String(fallback.id),
      repoId: fallback.repo_id ? String(fallback.repo_id) : null,
      exportDir: String(fallback.export_dir),
      filenameTemplate: String(fallback.filename_template),
      autoSave: Number(fallback.auto_save) === 1,
      postGithubComments: Number(fallback.post_github_comments) === 1,
      commentPolicy: fallback.comment_policy as OutputRuleRecord['commentPolicy'],
      minSeverity: fallback.min_severity as OutputRuleRecord['minSeverity'],
      updatedAt: String(fallback.updated_at)
    };
  }

  upsertPrThread(thread: Omit<PrThreadRecord, 'updatedAt'>): PrThreadRecord {
    const now = new Date().toISOString();
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO pr_threads (id, repo_id, pr_number, github_comment_id, file, line, finding_id, status, last_commit_sha, round_number, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             status = excluded.status, last_commit_sha = excluded.last_commit_sha,
             round_number = excluded.round_number, updated_at = excluded.updated_at`
        )
        .run(
          thread.id,
          thread.repoId,
          thread.prNumber,
          thread.githubCommentId,
          thread.file,
          thread.line,
          thread.findingId,
          thread.status,
          thread.lastCommitSha,
          thread.roundNumber,
          now
        );
    });
    return { ...thread, updatedAt: now };
  }

  listPrThreads(repoId: string, prNumber: number): PrThreadRecord[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM pr_threads WHERE repo_id = ? AND pr_number = ?')
      .all(repoId, prNumber) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      prNumber: Number(r.pr_number),
      githubCommentId: r.github_comment_id ? String(r.github_comment_id) : null,
      file: String(r.file),
      line: Number(r.line),
      findingId: r.finding_id ? String(r.finding_id) : null,
      status: r.status as PrThreadRecord['status'],
      lastCommitSha: r.last_commit_sha ? String(r.last_commit_sha) : null,
      roundNumber: Number(r.round_number),
      updatedAt: String(r.updated_at)
    }));
  }

  getPrReviewCheckpoint(repoId: string, prNumber: number): PrReviewCheckpointRecord | null {
    const row = this.ctx.db
      .prepare('SELECT * FROM pr_review_checkpoints WHERE repo_id = ? AND pr_number = ?')
      .get(repoId, prNumber) as Record<string, unknown> | undefined;
    if (!row) return null;
    let reviewedCommits: string[] = [];
    try {
      const parsed = JSON.parse(String(row.reviewed_commits_json || '[]'));
      if (Array.isArray(parsed)) reviewedCommits = parsed.map((x) => String(x)).filter(Boolean);
    } catch {
      reviewedCommits = [];
    }
    return {
      repoId: String(row.repo_id),
      prNumber: Number(row.pr_number),
      baseRef: String(row.base_ref),
      lastReviewedHeadSha: String(row.last_reviewed_head_sha),
      lastReviewedJobId: row.last_reviewed_job_id ? String(row.last_reviewed_job_id) : null,
      reviewedCommits,
      updatedAt: String(row.updated_at)
    };
  }

  upsertPrReviewCheckpoint(input: {
    repoId: string;
    prNumber: number;
    baseRef: string;
    lastReviewedHeadSha?: string;
    lastReviewedJobId?: string | null;
    additionalReviewedCommits?: string[];
  }): PrReviewCheckpointRecord {
    const existing = this.getPrReviewCheckpoint(input.repoId, input.prNumber);
    const now = new Date().toISOString();
    const headSha = input.lastReviewedHeadSha || existing?.lastReviewedHeadSha || '';
    const jobId = input.lastReviewedJobId !== undefined ? input.lastReviewedJobId : (existing?.lastReviewedJobId ?? null);
    const mergedCommits = Array.from(
      new Set([
        ...(existing?.reviewedCommits ?? []),
        ...(headSha ? [headSha] : []),
        ...(input.additionalReviewedCommits ?? [])
      ].filter(Boolean))
    ).slice(-200);
    this.ctx.db
      .prepare(
        `INSERT INTO pr_review_checkpoints (
           repo_id, pr_number, base_ref, last_reviewed_head_sha, last_reviewed_job_id, reviewed_commits_json, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(repo_id, pr_number) DO UPDATE SET
           base_ref = excluded.base_ref,
           last_reviewed_head_sha = excluded.last_reviewed_head_sha,
           last_reviewed_job_id = excluded.last_reviewed_job_id,
           reviewed_commits_json = excluded.reviewed_commits_json,
           updated_at = excluded.updated_at`
      )
      .run(
        input.repoId,
        input.prNumber,
        input.baseRef,
        headSha,
        jobId,
        JSON.stringify(mergedCommits),
        now
      );
    return {
      repoId: input.repoId,
      prNumber: input.prNumber,
      baseRef: input.baseRef,
      lastReviewedHeadSha: headSha,
      lastReviewedJobId: jobId,
      reviewedCommits: mergedCommits,
      updatedAt: now
    };
  }

  saveSeoGeoRun(input: {
    repoId?: string | null;
    url: string;
    mode: 'code' | 'live';
    seoScore: number;
    geoScore: number;
    vitalsScore: number;
    a11yScore: number;
    desktopLcpMs?: number | null;
    mobileLcpMs?: number | null;
    desktopCls?: number | null;
    mobileCls?: number | null;
    resultJson: unknown;
  }): SeoGeoRunRecord {
    const id = `seo-${crypto.randomUUID().slice(0, 12)}`;
    const createdAt = new Date().toISOString();
    this.ctx.db
      .prepare(
        `INSERT INTO seo_geo_runs (
          id, repo_id, url, mode, seo_score, geo_score, vitals_score, a11y_score,
          desktop_lcp_ms, mobile_lcp_ms, desktop_cls, mobile_cls, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.repoId ?? null,
        input.url,
        input.mode,
        Math.round(input.seoScore),
        Math.round(input.geoScore),
        Math.round(input.vitalsScore),
        Math.round(input.a11yScore),
        input.desktopLcpMs ?? null,
        input.mobileLcpMs ?? null,
        input.desktopCls ?? null,
        input.mobileCls ?? null,
        JSON.stringify(input.resultJson),
        createdAt
      );
    return this.getSeoGeoRun(id)!;
  }

  getSeoGeoRun(id: string): SeoGeoRunRecord | null {
    const r = this.ctx.db.prepare('SELECT * FROM seo_geo_runs WHERE id = ?').get(id) as Record<string, unknown> | undefined;
    if (!r) return null;
    let parsed: unknown = null;
    try {
      parsed = r.result_json ? JSON.parse(String(r.result_json)) : null;
    } catch {
      parsed = null;
    }
    return {
      id: String(r.id),
      repoId: r.repo_id ? String(r.repo_id) : null,
      url: String(r.url),
      mode: r.mode === 'code' ? 'code' : 'live',
      seoScore: Number(r.seo_score ?? 0),
      geoScore: Number(r.geo_score ?? 0),
      vitalsScore: Number(r.vitals_score ?? 0),
      a11yScore: Number(r.a11y_score ?? 0),
      desktopLcpMs: r.desktop_lcp_ms !== null && r.desktop_lcp_ms !== undefined ? Number(r.desktop_lcp_ms) : null,
      mobileLcpMs: r.mobile_lcp_ms !== null && r.mobile_lcp_ms !== undefined ? Number(r.mobile_lcp_ms) : null,
      desktopCls: r.desktop_cls !== null && r.desktop_cls !== undefined ? Number(r.desktop_cls) : null,
      mobileCls: r.mobile_cls !== null && r.mobile_cls !== undefined ? Number(r.mobile_cls) : null,
      resultJson: parsed,
      createdAt: String(r.created_at)
    };
  }

  listSeoGeoRuns(limit = 30, repoId?: string | null): SeoGeoRunSummary[] {
    const rows = (
      repoId
        ? this.ctx.db
            .prepare(
              `SELECT id, repo_id, url, mode, seo_score, geo_score, vitals_score, a11y_score,
               desktop_lcp_ms, mobile_lcp_ms, desktop_cls, mobile_cls, created_at
               FROM seo_geo_runs WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?`
            )
            .all(repoId, limit)
        : this.ctx.db
            .prepare(
              `SELECT id, repo_id, url, mode, seo_score, geo_score, vitals_score, a11y_score,
               desktop_lcp_ms, mobile_lcp_ms, desktop_cls, mobile_cls, created_at
               FROM seo_geo_runs ORDER BY created_at DESC LIMIT ?`
            )
            .all(limit)
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: r.repo_id ? String(r.repo_id) : null,
      url: String(r.url),
      mode: r.mode === 'code' ? 'code' : 'live',
      seoScore: Number(r.seo_score ?? 0),
      geoScore: Number(r.geo_score ?? 0),
      vitalsScore: Number(r.vitals_score ?? 0),
      a11yScore: Number(r.a11y_score ?? 0),
      desktopLcpMs: r.desktop_lcp_ms !== null && r.desktop_lcp_ms !== undefined ? Number(r.desktop_lcp_ms) : null,
      mobileLcpMs: r.mobile_lcp_ms !== null && r.mobile_lcp_ms !== undefined ? Number(r.mobile_lcp_ms) : null,
      desktopCls: r.desktop_cls !== null && r.desktop_cls !== undefined ? Number(r.desktop_cls) : null,
      mobileCls: r.mobile_cls !== null && r.mobile_cls !== undefined ? Number(r.mobile_cls) : null,
      createdAt: String(r.created_at)
    }));
  }

  recordPrRuleFeedback(input: {
    repoId: string;
    ruleId: string;
    signal: PrRuleFeedbackSignal;
    actor?: string | null;
    note?: string | null;
  }): PrRuleFeedbackRecord {
    const cleanRuleId = input.ruleId.trim();
    if (!cleanRuleId) {
      throw new Error('ruleId is required for PR feedback telemetry.');
    }
    const existing = this.getRepoRuleFeedback(input.repoId, cleanRuleId);
    const thumbsUp = (existing?.thumbsUp ?? 0) + (input.signal === 'thumbs_up' ? 1 : 0);
    const thumbsDown = (existing?.thumbsDown ?? 0) + (input.signal === 'thumbs_down' ? 1 : 0);
    const fpReports = (existing?.fpReports ?? 0) + (input.signal === 'false_positive' ? 1 : 0);
    const ignoreReports = (existing?.ignoreReports ?? 0) + (input.signal === 'ignore' ? 1 : 0);

    // Weighted suppression score: false-positive / ignore / thumbs-down raise suppression, thumbs-up decays it
    const negScore = fpReports * 0.45 + ignoreReports * 0.4 + thumbsDown * 0.25;
    const posScore = thumbsUp * 0.2;
    const suppressionWeight = Number(Math.max(0, Math.min(1, negScore - posScore)).toFixed(3));
    const autoDemoted = suppressionWeight >= 0.5 || fpReports >= 2 || ignoreReports >= 2;
    const now = new Date().toISOString();

    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO pr_rule_feedback (
             repo_id, rule_id, thumbs_up, thumbs_down, fp_reports, ignore_reports,
             suppression_weight, auto_demoted, last_signal, last_actor, last_note, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(repo_id, rule_id) DO UPDATE SET
             thumbs_up = excluded.thumbs_up,
             thumbs_down = excluded.thumbs_down,
             fp_reports = excluded.fp_reports,
             ignore_reports = excluded.ignore_reports,
             suppression_weight = excluded.suppression_weight,
             auto_demoted = excluded.auto_demoted,
             last_signal = excluded.last_signal,
             last_actor = excluded.last_actor,
             last_note = excluded.last_note,
             updated_at = excluded.updated_at`
        )
        .run(
          input.repoId,
          cleanRuleId,
          thumbsUp,
          thumbsDown,
          fpReports,
          ignoreReports,
          suppressionWeight,
          autoDemoted ? 1 : 0,
          input.signal,
          input.actor ?? null,
          input.note ? maskSecrets(input.note).slice(0, 240) : null,
          now
        );
    });

    return {
      repoId: input.repoId,
      ruleId: cleanRuleId,
      thumbsUp,
      thumbsDown,
      fpReports,
      ignoreReports,
      suppressionWeight,
      autoDemoted,
      lastSignal: input.signal,
      lastActor: input.actor ?? null,
      lastNote: input.note ? maskSecrets(input.note).slice(0, 240) : null,
      updatedAt: now
    };
  }

  getRepoRuleFeedback(repoId: string, ruleId: string): PrRuleFeedbackRecord | null {
    const r = this.ctx.db
      .prepare('SELECT * FROM pr_rule_feedback WHERE repo_id = ? AND rule_id = ?')
      .get(repoId, ruleId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      repoId: String(r.repo_id),
      ruleId: String(r.rule_id),
      thumbsUp: Number(r.thumbs_up ?? 0),
      thumbsDown: Number(r.thumbs_down ?? 0),
      fpReports: Number(r.fp_reports ?? 0),
      ignoreReports: Number(r.ignore_reports ?? 0),
      suppressionWeight: Number(r.suppression_weight ?? 0),
      autoDemoted: Number(r.auto_demoted ?? 0) === 1,
      lastSignal: String(r.last_signal ?? 'thumbs_up') as PrRuleFeedbackSignal,
      lastActor: r.last_actor ? String(r.last_actor) : null,
      lastNote: r.last_note ? String(r.last_note) : null,
      updatedAt: String(r.updated_at)
    };
  }

  listRepoRuleFeedback(repoId: string): PrRuleFeedbackRecord[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM pr_rule_feedback WHERE repo_id = ? ORDER BY suppression_weight DESC, updated_at DESC')
      .all(repoId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      repoId: String(r.repo_id),
      ruleId: String(r.rule_id),
      thumbsUp: Number(r.thumbs_up ?? 0),
      thumbsDown: Number(r.thumbs_down ?? 0),
      fpReports: Number(r.fp_reports ?? 0),
      ignoreReports: Number(r.ignore_reports ?? 0),
      suppressionWeight: Number(r.suppression_weight ?? 0),
      autoDemoted: Number(r.auto_demoted ?? 0) === 1,
      lastSignal: String(r.last_signal ?? 'thumbs_up') as PrRuleFeedbackSignal,
      lastActor: r.last_actor ? String(r.last_actor) : null,
      lastNote: r.last_note ? String(r.last_note) : null,
      updatedAt: String(r.updated_at)
    }));
  }

  recordPolicyOverride(input: {
    repoId?: string | null;
    jobId?: string | null;
    findingId?: string | null;
    actor: string;
    actorRole: string;
    ruleId: string;
    reason: string;
  }): PolicyOverrideAuditRecord {
    const cleanActor = input.actor.trim() || 'unknown';
    const cleanRule = input.ruleId.trim() || 'MERGE_GATE';
    const cleanReason = maskSecrets(input.reason.trim() || 'Manual policy override').slice(0, 500);
    const createdAt = new Date().toISOString();
    const id = `ovr-${crypto.randomUUID().slice(0, 12)}`;

    let record!: PolicyOverrideAuditRecord;
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        const lastRow = this.ctx.db
          .prepare('SELECT seq, entry_hash FROM policy_override_audit_log ORDER BY seq DESC LIMIT 1')
          .get() as { seq?: number; entry_hash?: string } | undefined;
        const seq = Number(lastRow?.seq ?? 0) + 1;
        const prevHash = String(lastRow?.entry_hash ?? 'GENESIS');
        const payloadToHash = JSON.stringify({
          id,
          seq,
          repoId: input.repoId ?? null,
          jobId: input.jobId ?? null,
          findingId: input.findingId ?? null,
          actor: cleanActor,
          actorRole: input.actorRole,
          ruleId: cleanRule,
          reason: cleanReason,
          prevHash,
          createdAt
        });
        const entryHash = crypto.createHash('sha256').update(payloadToHash).digest('hex');

        this.ctx.db
          .prepare(
            `INSERT INTO policy_override_audit_log (
               id, seq, repo_id, job_id, finding_id, actor, actor_role, rule_id, reason, prev_hash, entry_hash, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            id,
            seq,
            input.repoId ?? null,
            input.jobId ?? null,
            input.findingId ?? null,
            cleanActor,
            input.actorRole,
            cleanRule,
            cleanReason,
            prevHash,
            entryHash,
            createdAt
          );
        this.ctx.db.exec('COMMIT;');
        record = {
          id,
          seq,
          repoId: input.repoId ?? null,
          jobId: input.jobId ?? null,
          findingId: input.findingId ?? null,
          actor: cleanActor,
          actorRole: input.actorRole,
          ruleId: cleanRule,
          reason: cleanReason,
          prevHash,
          entryHash,
          createdAt
        };
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
    });
    return record;
  }

  listPolicyOverrideAuditLog(limit = 100, repoId?: string | null): PolicyOverrideAuditRecord[] {
    const rows = (
      repoId
        ? this.ctx.db
            .prepare('SELECT * FROM policy_override_audit_log WHERE repo_id = ? ORDER BY seq DESC LIMIT ?')
            .all(repoId, limit)
        : this.ctx.db.prepare('SELECT * FROM policy_override_audit_log ORDER BY seq DESC LIMIT ?').all(limit)
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      seq: Number(r.seq),
      repoId: r.repo_id ? String(r.repo_id) : null,
      jobId: r.job_id ? String(r.job_id) : null,
      findingId: r.finding_id ? String(r.finding_id) : null,
      actor: String(r.actor),
      actorRole: String(r.actor_role),
      ruleId: String(r.rule_id),
      reason: String(r.reason),
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash),
      createdAt: String(r.created_at)
    }));
  }

  verifyOverrideAuditLogIntegrity(): { valid: boolean; totalEntries: number; brokenSeq?: number } {
    const rows = this.ctx.db
      .prepare('SELECT * FROM policy_override_audit_log ORDER BY seq ASC')
      .all() as Array<Record<string, unknown>>;
    let expectedPrev = 'GENESIS';
    for (const r of rows) {
      const seq = Number(r.seq);
      const prevHash = String(r.prev_hash);
      const entryHash = String(r.entry_hash);
      const expectedEntryHash = crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            id: String(r.id),
            seq,
            repoId: r.repo_id ? String(r.repo_id) : null,
            jobId: r.job_id ? String(r.job_id) : null,
            findingId: r.finding_id ? String(r.finding_id) : null,
            actor: String(r.actor),
            actorRole: String(r.actor_role),
            ruleId: String(r.rule_id),
            reason: String(r.reason),
            prevHash,
            createdAt: String(r.created_at)
          })
        )
        .digest('hex');
      if (prevHash !== expectedPrev || entryHash !== expectedEntryHash) {
        return { valid: false, totalEntries: rows.length, brokenSeq: seq };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, totalEntries: rows.length };
  }
}
