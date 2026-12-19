import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ByokAiClient,
  CodePulseDatabase,
  CodePulseReviewEngine,
  renderReviewMarkdown,
  resolveAiConfigFromEnv,
  scanMainBranch,
  type AuditDepth,
  type ReviewMode,
  type ReviewTarget
} from '@codepulse-oss/core';
import { getDbPath, normalizeCliAuditDepth } from '../args.js';
import { renderOutputByFormat, resolveCliTargetContext } from './common.js';

export async function runScanCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const ctx = await resolveCliTargetContext(rest, flags);
  const repoPath = ctx.repoPath;
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({
      name: ctx.repoName,
      localPath: repoPath,
      githubOwner: ctx.parsedRemote?.owner ?? null,
      githubRepo: ctx.parsedRemote?.repo ?? null,
      sourceType: ctx.parsedRemote?.sourceType ?? 'local',
      isOwnedByUser: !ctx.parsedRemote,
      providerUrl: ctx.parsedRemote?.webUrl ?? null
    });
    const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
    const requestedMode = typeof flags.mode === 'string' ? (flags.mode as ReviewMode) : undefined;
    const auditDepth: AuditDepth = normalizeCliAuditDepth(flags.depth);
    if (flags['seo-geo'] || ctx.prNumber || (requestedMode && requestedMode !== 'deep' && requestedMode !== 'comprehensive')) {
      const mode: ReviewMode = flags['seo-geo'] ? 'seo-geo' : requestedMode ?? 'debate';
      const target: ReviewTarget = ctx.prNumber ? 'pr' : 'directory';
      const engine = new CodePulseReviewEngine(db);
      const output = await engine.runReview({
        repoId: repo.id,
        repoPath,
        target,
        mode,
        auditDepth,
        baseRef: ctx.baseRef,
        headRef: ctx.headRef,
        aiClient
      });
      const format = typeof flags.format === 'string' ? flags.format.toLowerCase() : flags.json ? 'json' : 'markdown';
      const rendered = await renderOutputByFormat(output, format, { repoName: repo.name, mode, target });
      if (typeof flags.out === 'string') {
        const outPath = path.resolve(flags.out);
        await fs.mkdir(path.dirname(outPath), { recursive: true });
        await fs.writeFile(outPath, rendered + '\n', 'utf8');
        console.log(`Wrote ${format.toUpperCase()} report -> ${outPath}`);
      } else {
        console.log(rendered);
      }
      return;
    }
    const res = await scanMainBranch(db, {
      repoId: repo.id,
      repoPath,
      mode: requestedMode ?? 'comprehensive',
      auditDepth,
      forceFullRescan: Boolean(flags.force),
      executeTests: Boolean(flags['run-tests']),
      includeBuildArtifacts: Boolean(flags['include-build-artifacts']),
      aiClient
    });
    const format = typeof flags.format === 'string' ? flags.format.toLowerCase() : flags.json ? 'json' : 'markdown';
    if (format === 'sarif') {
      const sarifStr = await renderOutputByFormat(res.output, 'sarif', {
        repoName: repo.name,
        mode: 'deep',
        target: 'main_full'
      });
      if (typeof flags.out === 'string') {
        const outPath = path.resolve(flags.out);
        await fs.mkdir(path.dirname(outPath), { recursive: true });
        await fs.writeFile(outPath, sarifStr + '\n', 'utf8');
        console.log(`Wrote SARIF report -> ${outPath}`);
      } else {
        console.log(sarifStr);
      }
    } else if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(renderReviewMarkdown(res.output, { repoName: repo.name, mode: 'deep', target: 'main_full' }));
    }
  } finally {
    db.close();
  }
}
