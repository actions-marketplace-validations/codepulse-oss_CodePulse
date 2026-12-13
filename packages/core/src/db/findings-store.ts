import crypto from 'node:crypto';
import { cosineSimilarityFloat32 } from '../ai/local-embeddings.js';
import {
  computeGiniCoefficient,
  computeLinearForecastAndAnomalies
} from '../math/math-engine.js';
import type {
  AstEdgeRecord,
  AstNodeRecord,
  FindingStatus,
  ReviewFinding
} from '../types/review.js';
import { maskSecrets, yieldEventLoop } from '../utils/platform.js';
import {
  computePulseScore,
  maskSecretsDeep,
  type DbStoreContext,
  type PulseHistoryRecord,
  type SecurityTrendsReport,
  type SliceRecord
} from './store-types.js';

export class FindingsStore {
  constructor(private readonly ctx: DbStoreContext) {}

  getFileCacheMap(repoId: string): Map<string, string> {
    const rows = this.ctx.db
      .prepare('SELECT file, sha256 FROM file_index_cache WHERE repo_id = ?')
      .all(repoId) as Array<{ file: string; sha256: string }>;
    const map = new Map<string, string>();
    for (const row of rows) map.set(row.file, row.sha256);
    return map;
  }

  replaceFileAst(
    repoId: string,
    file: string,
    fileSha: string,
    language: string,
    nodes: AstNodeRecord[],
    edges: AstEdgeRecord[]
  ): void {
    const now = new Date().toISOString();
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        this.ctx.db.prepare('DELETE FROM ast_edges WHERE repo_id = ? AND file = ?').run(repoId, file);
        this.ctx.db.prepare('DELETE FROM ast_nodes WHERE repo_id = ? AND file = ?').run(repoId, file);

        const insertNode = this.ctx.db.prepare(
          `INSERT INTO ast_nodes (id, repo_id, file, kind, name, qualified_name, line_start, line_end, signature, language, cyclomatic_complexity, cognitive_complexity, line_count)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        );
        for (const n of nodes) {
          insertNode.run(
            n.id,
            repoId,
            n.file,
            n.kind,
            n.name,
            n.qualifiedName,
            n.lineStart,
            n.lineEnd,
            n.signature ?? null,
            n.language,
            n.cyclomaticComplexity ?? 1,
            n.cognitiveComplexity ?? 0,
            n.lineCount ?? Math.max(1, n.lineEnd - n.lineStart + 1)
          );
        }

        const insertEdge = this.ctx.db.prepare(
          `INSERT INTO ast_edges (id, repo_id, source_node_id, target_name, target_node_id, kind, file, line)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        );
        for (const e of edges) {
          insertEdge.run(e.id, repoId, e.sourceNodeId, e.targetName, e.targetNodeId ?? null, e.kind, e.file, e.line);
        }

        this.ctx.db
          .prepare(
            `INSERT INTO file_index_cache (repo_id, file, sha256, language, indexed_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(repo_id, file) DO UPDATE SET sha256 = excluded.sha256, language = excluded.language, indexed_at = excluded.indexed_at`
          )
          .run(repoId, file, fileSha, language, now);

        this.ctx.db.exec('COMMIT');
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      }
    });
  }

  removeFileAst(repoId: string, file: string): void {
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        this.ctx.db.prepare('DELETE FROM ast_edges WHERE repo_id = ? AND file = ?').run(repoId, file);
        this.ctx.db.prepare('DELETE FROM ast_nodes WHERE repo_id = ? AND file = ?').run(repoId, file);
        this.ctx.db.prepare('DELETE FROM file_index_cache WHERE repo_id = ? AND file = ?').run(repoId, file);
        this.ctx.db.exec('COMMIT');
      } catch (err) {
        try {
          this.ctx.db.exec('ROLLBACK');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      }
    });
  }

  getAstNodesForRepo(repoId: string): AstNodeRecord[] {
    const rows = this.ctx.db.prepare('SELECT * FROM ast_nodes WHERE repo_id = ?').all(repoId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      file: String(r.file),
      kind: r.kind as AstNodeRecord['kind'],
      name: String(r.name),
      qualifiedName: String(r.qualified_name),
      lineStart: Number(r.line_start),
      lineEnd: Number(r.line_end),
      signature: r.signature ? String(r.signature) : undefined,
      language: String(r.language),
      cyclomaticComplexity: r.cyclomatic_complexity != null ? Number(r.cyclomatic_complexity) : 1,
      cognitiveComplexity: r.cognitive_complexity != null ? Number(r.cognitive_complexity) : 0,
      lineCount: r.line_count != null ? Number(r.line_count) : Math.max(1, Number(r.line_end) - Number(r.line_start) + 1)
    }));
  }

  getAstEdgesForRepo(repoId: string): AstEdgeRecord[] {
    const rows = this.ctx.db.prepare('SELECT * FROM ast_edges WHERE repo_id = ?').all(repoId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      sourceNodeId: String(r.source_node_id),
      targetName: String(r.target_name),
      targetNodeId: r.target_node_id ? String(r.target_node_id) : undefined,
      kind: r.kind as AstEdgeRecord['kind'],
      file: String(r.file),
      line: Number(r.line)
    }));
  }

  saveFindings(jobId: string, repoId: string, findings: ReviewFinding[]): void {
    const now = new Date().toISOString();
    const stmt = this.ctx.db.prepare(
      `INSERT INTO findings (
        id, job_id, repo_id, severity, tier, confidence, category, title, body,
        file, line_start, line_end, symbol, source, rule_id, blast_radius_json,
        recommendation, patch_suggestion, evidence, debate_json, metadata_json, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        job_id = excluded.job_id,
        repo_id = excluded.repo_id,
        severity = excluded.severity,
        tier = excluded.tier,
        confidence = excluded.confidence,
        category = excluded.category,
        title = excluded.title,
        body = excluded.body,
        file = excluded.file,
        line_start = excluded.line_start,
        line_end = excluded.line_end,
        symbol = excluded.symbol,
        source = excluded.source,
        rule_id = excluded.rule_id,
        blast_radius_json = excluded.blast_radius_json,
        recommendation = excluded.recommendation,
        patch_suggestion = excluded.patch_suggestion,
        evidence = excluded.evidence,
        debate_json = excluded.debate_json,
        metadata_json = excluded.metadata_json,
        status = excluded.status,
        updated_at = excluded.updated_at`
    );
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        for (const f of findings) {
          const metaObj = {
            ...(f.cwe ? { cwe: f.cwe } : {}),
            ...(f.cveId ? { cveId: f.cveId } : {}),
            ...(f.epssScore !== undefined ? { epssScore: f.epssScore } : {}),
            ...(f.epssPercentile !== undefined ? { epssPercentile: f.epssPercentile } : {}),
            ...(f.cisaKev !== undefined ? { cisaKev: f.cisaKev } : {}),
            ...(f.reachability ? { reachability: f.reachability } : {}),
            ...(f.call_path?.length ? { call_path: f.call_path } : {}),
            ...(f.corroborated_by?.length ? { corroborated_by: f.corroborated_by } : {}),
            ...(f.compliance_tags?.length ? { compliance_tags: f.compliance_tags } : {}),
            ...(f.archeology ? { archeology: f.archeology } : {})
          };
          stmt.run(
            f.id,
            jobId,
            repoId,
            f.severity,
            f.tier ?? null,
            f.confidence,
            f.category,
            maskSecrets(f.title),
            maskSecrets(f.body),
            f.file,
            f.line_start,
            f.line_end,
            f.symbol ?? null,
            f.source,
            f.rule_id ?? null,
            JSON.stringify(maskSecretsDeep(f.blast_radius)),
            maskSecrets(f.recommendation),
            f.patch_suggestion ? maskSecrets(f.patch_suggestion) : null,
            f.evidence ? maskSecrets(f.evidence) : null,
            f.debate ? JSON.stringify(maskSecretsDeep(f.debate)) : null,
            Object.keys(metaObj).length > 0 ? JSON.stringify(maskSecretsDeep(metaObj)) : null,
            f.status,
            now,
            now
          );
        }
        this.ctx.db.exec('COMMIT');
      } catch (err) {
        this.ctx.db.exec('ROLLBACK');
        throw err;
      }
    });
  }

  async saveFindingsAsync(jobId: string, repoId: string, findings: ReviewFinding[]): Promise<void> {
    if (findings.length <= 80) {
      this.saveFindings(jobId, repoId, findings);
      return;
    }
    const BATCH = 80;
    for (let i = 0; i < findings.length; i += BATCH) {
      this.saveFindings(jobId, repoId, findings.slice(i, i + BATCH));
      await yieldEventLoop();
    }
  }

  getFindingsByJob(jobId: string): ReviewFinding[] {
    const rows = this.ctx.db.prepare('SELECT * FROM findings WHERE job_id = ?').all(jobId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapFinding(r));
  }

  listFindingsForRepo(repoId: string, limit = 120): ReviewFinding[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM findings WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(repoId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapFinding(r));
  }

  getFinding(findingId: string): (ReviewFinding & { jobId: string; repoId: string }) | null {
    const row = this.ctx.db.prepare('SELECT * FROM findings WHERE id = ?').get(findingId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      ...this.mapFinding(row),
      jobId: String(row.job_id),
      repoId: String(row.repo_id)
    };
  }

  updateFindingStatus(findingId: string, status: FindingStatus): void {
    this.ctx.db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(status, new Date().toISOString(), findingId);
  }

  private mapFinding(row: Record<string, unknown>): ReviewFinding {
    let extra: Record<string, unknown> = {};
    if (row.metadata_json) {
      try {
        extra = JSON.parse(String(row.metadata_json)) as Record<string, unknown>;
      } catch {
        extra = {};
      }
    }
    return {
      id: String(row.id),
      severity: row.severity as ReviewFinding['severity'],
      tier: row.tier ? (String(row.tier) as ReviewFinding['tier']) : undefined,
      confidence: Number(row.confidence),
      category: row.category as ReviewFinding['category'],
      title: String(row.title),
      body: String(row.body),
      file: String(row.file),
      line_start: Number(row.line_start),
      line_end: Number(row.line_end),
      symbol: row.symbol ? String(row.symbol) : undefined,
      source: row.source as ReviewFinding['source'],
      rule_id: row.rule_id ? String(row.rule_id) : undefined,
      ...(typeof extra.cwe === 'string' ? { cwe: extra.cwe } : {}),
      ...(typeof extra.cveId === 'string' ? { cveId: extra.cveId } : {}),
      ...(typeof extra.epssScore === 'number' ? { epssScore: extra.epssScore } : {}),
      ...(typeof extra.epssPercentile === 'number' ? { epssPercentile: extra.epssPercentile } : {}),
      ...(typeof extra.cisaKev === 'boolean' ? { cisaKev: extra.cisaKev } : {}),
      ...(typeof extra.reachability === 'string' ? { reachability: extra.reachability as ReviewFinding['reachability'] } : {}),
      ...(Array.isArray(extra.call_path) ? { call_path: extra.call_path as string[] } : {}),
      ...(Array.isArray(extra.corroborated_by) ? { corroborated_by: extra.corroborated_by as string[] } : {}),
      ...(Array.isArray(extra.compliance_tags) ? { compliance_tags: extra.compliance_tags as string[] } : {}),
      ...(extra.archeology && typeof extra.archeology === 'object' ? { archeology: extra.archeology as ReviewFinding['archeology'] } : {}),
      blast_radius: (() => {
        try {
          return JSON.parse(String(row.blast_radius_json));
        } catch {
          return { risk_score: 0, direct_callers: [], affected_tests: [], impacted_files: [] };
        }
      })(),
      recommendation: String(row.recommendation),
      patch_suggestion: row.patch_suggestion ? String(row.patch_suggestion) : undefined,
      evidence: row.evidence ? String(row.evidence) : undefined,
      debate: (() => {
        if (!row.debate_json) return undefined;
        try {
          return JSON.parse(String(row.debate_json));
        } catch {
          return undefined;
        }
      })(),
      status: row.status as FindingStatus
    };
  }

  upsertSlice(slice: Omit<SliceRecord, 'updatedAt'>): SliceRecord {
    const now = new Date().toISOString();
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO slices (id, repo_id, job_id, name, domain, files_json, tree_sha, status, risk_score, summary, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             files_json = excluded.files_json, tree_sha = excluded.tree_sha, status = excluded.status,
             risk_score = excluded.risk_score, summary = excluded.summary, updated_at = excluded.updated_at`
        )
        .run(
          slice.id,
          slice.repoId,
          slice.jobId,
          slice.name,
          slice.domain,
          JSON.stringify(slice.files),
          slice.treeSha,
          slice.status,
          slice.riskScore,
          slice.summary,
          now
        );
    });
    return { ...slice, updatedAt: now };
  }

  listSlices(repoId: string, jobId?: string): SliceRecord[] {
    const rows = jobId
      ? (this.ctx.db.prepare('SELECT * FROM slices WHERE repo_id = ? AND job_id = ?').all(repoId, jobId) as Array<Record<string, unknown>>)
      : (this.ctx.db.prepare('SELECT * FROM slices WHERE repo_id = ?').all(repoId) as Array<Record<string, unknown>>);
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      jobId: r.job_id ? String(r.job_id) : null,
      name: String(r.name),
      domain: String(r.domain),
      files: JSON.parse(String(r.files_json)) as string[],
      treeSha: r.tree_sha ? String(r.tree_sha) : null,
      status: r.status as SliceRecord['status'],
      riskScore: Number(r.risk_score),
      summary: r.summary ? String(r.summary) : null,
      updatedAt: String(r.updated_at)
    }));
  }

  recordPulseScore(input: {
    repoId: string;
    jobId?: string | null;
    findings: ReviewFinding[];
  }): PulseHistoryRecord {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of input.findings) {
      if (f.status === 'dismissed' || f.status === 'verified_fixed') continue;
      if (f.severity === 'critical') counts.critical++;
      else if (f.severity === 'high') counts.high++;
      else if (f.severity === 'medium') counts.medium++;
      else counts.low++;
    }
    const pulseScore = computePulseScore(counts);
    const record: PulseHistoryRecord = {
      id: `pulse-${crypto.randomUUID().slice(0, 12)}`,
      repoId: input.repoId,
      jobId: input.jobId ?? null,
      pulseScore,
      criticalCount: counts.critical,
      highCount: counts.high,
      mediumCount: counts.medium,
      lowCount: counts.low,
      totalFindings: counts.critical + counts.high + counts.medium + counts.low,
      createdAt: new Date().toISOString()
    };
    this.ctx.db
      .prepare(
        `INSERT INTO pulse_history (id, repo_id, job_id, pulse_score, critical_count, high_count, medium_count, low_count, total_findings, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.repoId,
        record.jobId,
        record.pulseScore,
        record.criticalCount,
        record.highCount,
        record.mediumCount,
        record.lowCount,
        record.totalFindings,
        record.createdAt
      );
    return record;
  }

  listPulseHistory(repoId: string, limit = 30): PulseHistoryRecord[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM pulse_history WHERE repo_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(repoId, limit) as Array<Record<string, unknown>>;
    return rows.reverse().map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      jobId: r.job_id ? String(r.job_id) : null,
      pulseScore: Number(r.pulse_score),
      criticalCount: Number(r.critical_count),
      highCount: Number(r.high_count),
      mediumCount: Number(r.medium_count),
      lowCount: Number(r.low_count),
      totalFindings: Number(r.total_findings),
      createdAt: String(r.created_at)
    }));
  }

  getSecurityTrends(repoId: string, days = 90): SecurityTrendsReport {
    const cutoffIso = new Date(Date.now() - Math.max(1, days) * 86_400_000).toISOString();
    const snapshots = this.ctx.db
      .prepare('SELECT * FROM pulse_history WHERE repo_id = ? AND created_at >= ? ORDER BY created_at ASC')
      .all(repoId, cutoffIso) as Array<Record<string, unknown>>;

    const findingsRows = this.ctx.db
      .prepare('SELECT category, severity, status, created_at, updated_at FROM findings WHERE repo_id = ?')
      .all(repoId) as Array<Record<string, unknown>>;

    let openCount = 0;
    let fixedCount = 0;
    let totalResolutionMs = 0;
    let resolvedWithDuration = 0;
    const catMap = new Map<string, number>();

    for (const row of findingsRows) {
      const st = String(row.status ?? 'open');
      const cat = String(row.category ?? 'security');
      catMap.set(cat, (catMap.get(cat) ?? 0) + 1);
      if (st === 'verified_fixed' || st === 'dismissed') {
        fixedCount++;
        const startMs = Date.parse(String(row.created_at ?? ''));
        const endMs = Date.parse(String(row.updated_at ?? ''));
        if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
          totalResolutionMs += endMs - startMs;
          resolvedWithDuration++;
        }
      } else {
        openCount++;
      }
    }

    const mttrHours = resolvedWithDuration > 0
      ? Number((totalResolutionMs / resolvedWithDuration / 3_600_000).toFixed(2))
      : 0;

    const topCategories = Array.from(catMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);

    const series = snapshots.map((r) => ({
      date: String(r.created_at).slice(0, 10),
      createdAt: String(r.created_at),
      pulseScore: Number(r.pulse_score),
      critical: Number(r.critical_count),
      high: Number(r.high_count),
      medium: Number(r.medium_count),
      low: Number(r.low_count),
      totalFindings: Number(r.total_findings)
    }));

    const latestScore = series.length > 0 ? series[series.length - 1]!.pulseScore : 100;
    const firstScore = series.length > 0 ? series[0]!.pulseScore : latestScore;
    const fileCountRows = this.ctx.db
      .prepare('SELECT file, COUNT(*) AS cnt FROM findings WHERE repo_id = ? GROUP BY file')
      .all(repoId) as Array<{ file: string; cnt: number }>;
    const giniConcentration = computeGiniCoefficient(fileCountRows.map((r) => Number(r.cnt ?? 0)));
    const analytics = computeLinearForecastAndAnomalies(
      series.map((s) => s.pulseScore),
      5
    );

    return {
      repoId,
      days,
      latestPulseScore: latestScore,
      scoreDelta: latestScore - firstScore,
      openCount,
      fixedCount,
      mttrHours,
      topCategories,
      series,
      analytics,
      giniConcentration
    };
  }

  upsertCodeChunkEmbedding(input: {
    id: string;
    repoId: string;
    file: string;
    symbol?: string;
    lineStart?: number;
    lineEnd?: number;
    preview: string;
    embedding: Float32Array;
  }): void {
    const now = new Date().toISOString();
    const vecBytes = new Uint8Array(
      input.embedding.buffer,
      input.embedding.byteOffset,
      input.embedding.byteLength
    );

    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        this.ctx.db
          .prepare(
            `INSERT INTO code_chunk_vectors (id, repo_id, file, symbol, line_start, line_end, preview, embedding_blob, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               file = excluded.file,
               symbol = excluded.symbol,
               line_start = excluded.line_start,
               line_end = excluded.line_end,
               preview = excluded.preview,
               embedding_blob = excluded.embedding_blob,
               updated_at = excluded.updated_at`
          )
          .run(
            input.id,
            input.repoId,
            input.file,
            input.symbol ?? '',
            Math.max(1, input.lineStart ?? 1),
            Math.max(1, input.lineEnd ?? 1),
            maskSecrets(input.preview).slice(0, 600),
            vecBytes,
            now
          );

        if (this.ctx.vecExtensionLoaded) {
          const row = this.ctx.db
            .prepare('SELECT vec_rowid FROM code_chunk_vectors WHERE id = ?')
            .get(input.id) as { vec_rowid?: number | bigint } | undefined;
          if (row?.vec_rowid !== undefined) {
            const pk = BigInt(row.vec_rowid);
            this.ctx.db.prepare('DELETE FROM vec_code_chunks WHERE rowid = ?').run(pk);
            this.ctx.db.prepare('INSERT INTO vec_code_chunks(rowid, embedding) VALUES (?, ?)').run(pk, vecBytes);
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
    });
  }

  searchSimilarCodeChunks(
    repoId: string,
    queryVec: Float32Array,
    limit = 10
  ): Array<{
    id: string;
    file: string;
    symbol: string;
    lineStart: number;
    lineEnd: number;
    preview: string;
    similarity: number;
    backend: 'sqlite-vec' | 'cosine-fallback';
  }> {
    const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
    const qBytes = new Uint8Array(queryVec.buffer, queryVec.byteOffset, queryVec.byteLength);

    if (this.ctx.vecExtensionLoaded) {
      try {
        const kNeighbors = BigInt(Math.min(200, Math.max(safeLimit * 6, 30)));
        const rows = this.ctx.db
          .prepare(
            `SELECT c.id, c.file, c.symbol, c.line_start, c.line_end, c.preview, v.distance
             FROM vec_code_chunks v
             JOIN code_chunk_vectors c ON c.vec_rowid = v.rowid
             WHERE v.embedding MATCH ? AND k = ? AND c.repo_id = ?
             ORDER BY v.distance ASC
             LIMIT ?`
          )
          .all(qBytes, kNeighbors, repoId, safeLimit) as Array<Record<string, unknown>>;
        if (rows.length > 0) {
          return rows.map((r) => {
            const dist = Number(r.distance ?? 1);
            const similarity = Number(Math.max(0, 1 - (dist * dist) / 2).toFixed(4));
            return {
              id: String(r.id),
              file: String(r.file),
              symbol: String(r.symbol ?? ''),
              lineStart: Number(r.line_start ?? 1),
              lineEnd: Number(r.line_end ?? 1),
              preview: String(r.preview ?? ''),
              similarity,
              backend: 'sqlite-vec' as const
            };
          });
        }
      } catch {
        // Fall through to exact JS cosine scan
      }
    }

    const candidates = this.ctx.db
      .prepare(
        `SELECT id, file, symbol, line_start, line_end, preview, embedding_blob
         FROM code_chunk_vectors WHERE repo_id = ? LIMIT 1500`
      )
      .all(repoId) as Array<Record<string, unknown>>;
    return candidates
      .map((r) => {
        const raw = r.embedding_blob as Uint8Array;
        const vec = new Float32Array(raw.buffer, raw.byteOffset, Math.floor(raw.byteLength / 4));
        const similarity = Number(cosineSimilarityFloat32(queryVec, vec).toFixed(4));
        return {
          id: String(r.id),
          file: String(r.file),
          symbol: String(r.symbol ?? ''),
          lineStart: Number(r.line_start ?? 1),
          lineEnd: Number(r.line_end ?? 1),
          preview: String(r.preview ?? ''),
          similarity,
          backend: 'cosine-fallback' as const
        };
      })
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, safeLimit);
  }

  upsertBrainMemoryEmbedding(input: { entryId: string; repoId: string; embedding: Float32Array }): void {
    const now = new Date().toISOString();
    const vecBytes = new Uint8Array(
      input.embedding.buffer,
      input.embedding.byteOffset,
      input.embedding.byteLength
    );
    this.ctx.withWriteRetry(() => {
      this.ctx.db.exec('BEGIN IMMEDIATE;');
      try {
        this.ctx.db
          .prepare(
            `INSERT INTO brain_memory_vectors (entry_id, repo_id, embedding_blob, updated_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(entry_id) DO UPDATE SET
               embedding_blob = excluded.embedding_blob,
               updated_at = excluded.updated_at`
          )
          .run(input.entryId, input.repoId, vecBytes, now);
        if (this.ctx.vecExtensionLoaded) {
          const row = this.ctx.db
            .prepare('SELECT vec_rowid FROM brain_memory_vectors WHERE entry_id = ?')
            .get(input.entryId) as { vec_rowid?: number | bigint } | undefined;
          if (row?.vec_rowid !== undefined) {
            const pk = BigInt(row.vec_rowid);
            this.ctx.db.prepare('DELETE FROM vec_brain_memory WHERE rowid = ?').run(pk);
            this.ctx.db.prepare('INSERT INTO vec_brain_memory(rowid, embedding) VALUES (?, ?)').run(pk, vecBytes);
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
    });
  }

  searchSimilarBrainEntries(
    repoId: string,
    queryVec: Float32Array,
    limit = 10
  ): Array<{ entryId: string; similarity: number; backend: 'sqlite-vec' | 'cosine-fallback' }> {
    const safeLimit = Math.max(1, Math.min(40, Math.floor(limit)));
    const qBytes = new Uint8Array(queryVec.buffer, queryVec.byteOffset, queryVec.byteLength);

    if (this.ctx.vecExtensionLoaded) {
      try {
        const kNeighbors = BigInt(Math.min(120, Math.max(safeLimit * 4, 20)));
        const rows = this.ctx.db
          .prepare(
            `SELECT b.entry_id, v.distance
             FROM vec_brain_memory v
             JOIN brain_memory_vectors b ON b.vec_rowid = v.rowid
             WHERE v.embedding MATCH ? AND k = ? AND b.repo_id = ?
             ORDER BY v.distance ASC
             LIMIT ?`
          )
          .all(qBytes, kNeighbors, repoId, safeLimit) as Array<Record<string, unknown>>;
        if (rows.length > 0) {
          return rows.map((r) => {
            const dist = Number(r.distance ?? 1);
            return {
              entryId: String(r.entry_id),
              similarity: Number(Math.max(0, 1 - (dist * dist) / 2).toFixed(4)),
              backend: 'sqlite-vec' as const
            };
          });
        }
      } catch {
        // Fall through to exact cosine scan
      }
    }

    const candidates = this.ctx.db
      .prepare('SELECT entry_id, embedding_blob FROM brain_memory_vectors WHERE repo_id = ? LIMIT 800')
      .all(repoId) as Array<Record<string, unknown>>;
    return candidates
      .map((r) => {
        const raw = r.embedding_blob as Uint8Array;
        const vec = new Float32Array(raw.buffer, raw.byteOffset, Math.floor(raw.byteLength / 4));
        return {
          entryId: String(r.entry_id),
          similarity: Number(cosineSimilarityFloat32(queryVec, vec).toFixed(4)),
          backend: 'cosine-fallback' as const
        };
      })
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, safeLimit);
  }
}
