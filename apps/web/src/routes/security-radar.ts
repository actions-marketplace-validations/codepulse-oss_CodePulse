import fs from 'node:fs/promises';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import {
  GitAdapter,
  buildRopaDataFlowMap,
  correlateIncidentStackTrace,
  findHistoricalRegressions,
  proveLiveExploit,
  runCicdOptimizerAudit,
  runCrossLayerDriftRadar,
  runFinOpsAudit,
  runLlmSecurityScanner,
  runMigrationReplayAudit,
  runPolicyVsCodeOracle,
  safeResolveInside,
  verifyTicketAcceptanceCriteria
} from '@codepulse-oss/core';
import type { WebServerContext } from './context.js';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.codepulse', 'release', 'app-stage']);

async function collectRepoFiles(repoPath: string): Promise<string[]> {
  try {
    const git = new GitAdapter(repoPath);
    if (await git.isGitRepo()) {
      const tracked = await git.listTrackedFiles();
      if (tracked.length > 0) return tracked;
    }
  } catch {
    // Fallback to bounded directory walk
  }
  const files: string[] = [];
  const walk = async (dir: string, relBase: string, depth: number): Promise<void> => {
    if (depth > 8 || files.length >= 2500) return;
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (files.length >= 2500) break;
      if (entry.isSymbolicLink() || SKIP_DIRS.has(entry.name)) continue;
      const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await walk(path.join(dir, entry.name), rel, depth + 1);
      } else if (entry.isFile()) {
        files.push(rel);
      }
    }
  };
  await walk(repoPath, '', 0);
  return files;
}

export function registerSecurityRadarRoutes(
  app: FastifyInstance,
  ctx: WebServerContext,
  automationHandles?: { hasWatcher: (id: string) => boolean; hasSweep: (id: string) => boolean }
): void {
  const { db, applyRepoAutomationRuntime } = ctx;

  // PR Feedback & Rule Accuracy Stats
  app.get('/api/repos/:repoId/pr-feedback', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo) return reply.code(404).send({ error: 'Repository not found' });
    const stats = db.listRepoRuleFeedback(repoId);
    const totalHelpful = stats.reduce((s, r) => s + r.thumbsUp, 0);
    const totalFp = stats.reduce((s, r) => s + r.fpReports + r.thumbsDown, 0);
    const totalShown = stats.reduce((s, r) => s + r.thumbsUp + r.thumbsDown + r.fpReports + r.ignoreReports + r.ignoreReports, 0);
    const totalVotes = totalHelpful + totalFp + stats.reduce((s, r) => s + r.ignoreReports, 0);
    return {
      repoId,
      stats,
      summary: {
        rulesCount: stats.length,
        autoDemotedCount: stats.filter((r) => r.autoDemoted).length,
        totalShown: totalVotes || totalShown,
        totalHelpful,
        totalFp,
        helpfulRatePct: totalVotes > 0 ? Math.round((totalHelpful / totalVotes) * 100) : 100
      }
    };
  });

  // Cross-Layer Drift Radar + Policy-vs-Code Consistency Oracle
  app.post('/api/repos/:repoId/cross-layer-oracle', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const astNodes = db.getAstNodesForRepo(repoId);
    const [driftFindings, oracleFindings] = await Promise.all([
      runCrossLayerDriftRadar(repo.localPath, astNodes).catch(() => []),
      runPolicyVsCodeOracle({ repoPath: repo.localPath, files }).catch(() => [])
    ]);
    return {
      repoId,
      driftFindings,
      oracleFindings,
      findings: [...driftFindings, ...oracleFindings]
    };
  });

  // Privacy Engineering & RoPA PII Data-Flow Map
  app.get('/api/repos/:repoId/ropa', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const result = await buildRopaDataFlowMap({ repoPath: repo.localPath, files });
    return { repoId, ...result };
  });

  // Schema & Migration Simulator / PGlite Replay
  app.post('/api/repos/:repoId/migrations/replay', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const body = (request.body ?? {}) as { enablePglite?: boolean; baseRef?: string };
    const repo = db.getRepo(repoId);
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const result = await runMigrationReplayAudit({
      repoPath: repo.localPath,
      files,
      enablePglite: body.enablePglite ?? true,
      baseRef: body.baseRef ?? repo.defaultBranch ?? 'main'
    });
    return { repoId, ...result };
  });

  // Cloud FinOps, CI/CD Supply-Chain Optimizer & OWASP LLM Top-10 Scanner
  app.post('/api/repos/:repoId/finops-cicd-owasp', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const [finopsRes, cicdFindings, llmFindings] = await Promise.all([
      runFinOpsAudit({ repoPath: repo.localPath, files }).catch(() => ({ findings: [], estimatedMonthlyDeltaUsd: 0, itemsScanned: 0 })),
      runCicdOptimizerAudit({ repoPath: repo.localPath, files }).catch(() => []),
      runLlmSecurityScanner({ repoPath: repo.localPath, files }).catch(() => [])
    ]);
    return {
      repoId,
      finopsFindings: finopsRes.findings,
      estimatedMonthlyDeltaUsd: finopsRes.estimatedMonthlyDeltaUsd,
      cicdFindings,
      llmFindings,
      findings: [...finopsRes.findings, ...cicdFindings, ...llmFindings]
    };
  });

  // Production Incident Stack Correlator + Historical Bug Archeology
  app.post('/api/incidents/correlate', async (request, reply) => {
    const body = (request.body ?? {}) as { repoId?: string; trace?: string; payload?: string };
    const rawTrace = String(body.trace ?? body.payload ?? '').trim();
    if (!rawTrace) return reply.code(400).send({ error: 'trace or payload is required' });
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const [correlation, regressions] = await Promise.all([
      correlateIncidentStackTrace({
        repoPath: repo.localPath,
        traceOrPayload: rawTrace,
        db,
        repoId: repo.id
      }),
      findHistoricalRegressions({
        repoPath: repo.localPath,
        files: files.slice(0, 60),
        queryText: rawTrace.slice(0, 240),
        db,
        repoId: repo.id
      }).catch(() => [])
    ]);
    return { repoId: repo.id, correlation, regressions };
  });

  // Ticket Acceptance Criteria Verifier
  app.post('/api/tickets/verify', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      ticketTitle?: string;
      ticketText?: string;
      changedDiffText?: string;
    };
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    const files = await collectRepoFiles(repo.localPath).catch(() => [] as string[]);
    const ticketMarkdownTexts =
      body.ticketText && body.ticketText.trim()
        ? [{ source: body.ticketTitle?.trim() || 'Interactive Ticket', text: body.ticketText.trim() }]
        : undefined;
    const report = await verifyTicketAcceptanceCriteria({
      repoPath: repo.localPath,
      files,
      changedDiffText: body.changedDiffText,
      ticketMarkdownTexts
    });
    return { repoId: repo.id, ...report };
  });

  // Live Exploit-Before / Blocked-After Proof Runner
  app.post('/api/findings/:id/prove-exploit', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body ?? {}) as {
      patchedContent?: string;
      pocCommand?: string[];
      exploitTestCommand?: string[];
    };
    const finding = db.getFinding(id);
    if (!finding) return reply.code(404).send({ error: 'Finding not found' });
    const repo = db.getRepo(finding.repoId);
    if (!repo?.localPath) return reply.code(400).send({ error: 'Repository has no localPath' });

    const candidateContent =
      body.patchedContent ??
      finding.patch_suggestion ??
      (await fs.readFile(safeResolveInside(repo.localPath, finding.file), 'utf8').catch(() => ''));

    try {
      const proof = await proveLiveExploit({
        repoPath: repo.localPath,
        findingId: id,
        file: finding.file,
        patchedContentByFile: { [finding.file]: candidateContent },
        pocCommand: body.pocCommand ?? body.exploitTestCommand,
        db
      });
      return { ok: true, proof };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  // Scheduled Automation alias endpoints (/api/repos/:repoId/schedules alongside /automation)
  app.get('/api/repos/:repoId/schedules', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo) return reply.code(404).send({ error: 'Repository not found' });
    const schedule = db.getRepoSchedule(repoId) ?? {
      repoId,
      watchEnabled: false,
      intervalMinutes: 0,
      cronExpr: null,
      paused: false,
      lastRunAt: null,
      nextRunAt: null,
      updatedAt: new Date().toISOString()
    };
    return {
      schedule,
      watchActive: automationHandles?.hasWatcher(repoId) ?? false,
      sweepActive: automationHandles?.hasSweep(repoId) ?? false
    };
  });

  app.put('/api/repos/:repoId/schedules', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo) return reply.code(404).send({ error: 'Repository not found' });
    const body = (request.body ?? {}) as {
      watchEnabled?: boolean;
      intervalMinutes?: number;
      cronExpr?: string | null;
      paused?: boolean;
    };
    const schedule = db.upsertRepoSchedule({
      repoId,
      watchEnabled: body.watchEnabled,
      intervalMinutes: body.intervalMinutes,
      cronExpr: body.cronExpr,
      paused: body.paused
    });
    applyRepoAutomationRuntime?.(repoId);
    return {
      schedule,
      watchActive: automationHandles?.hasWatcher(repoId) ?? false,
      sweepActive: automationHandles?.hasSweep(repoId) ?? false
    };
  });
}
