import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ByokAiClient,
  CodePulseDatabase,
  CodePulseReviewEngine,
  GitAdapter,
  estimateScanBudget,
  loadCodePulseRepoConfig,
  resolveAiConfigFromEnv,
  runCommand,
  saveMarkdownReport,
  type AuditDepth,
  type ReviewMode,
  type ReviewTarget
} from '@codepulse-oss/core';
import { createRepoOctokitClient, postGitHubCheckRun, publishPrReview } from '@codepulse-oss/github';
import { getDbPath, normalizeCliAuditDepth } from '../args.js';
import { renderOutputByFormat, resolveCliTargetContext } from './common.js';

export async function runReviewCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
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
    const target: ReviewTarget = ctx.prNumber
      ? 'pr'
      : flags.local
        ? 'local_uncommitted'
        : flags.from || flags.to
          ? 'branch_diff'
          : flags.dir || ctx.parsedRemote
            ? 'directory'
            : 'local_uncommitted';
    const mode = (typeof flags.mode === 'string' ? flags.mode : 'debate') as ReviewMode;
    const auditDepth: AuditDepth = normalizeCliAuditDepth(flags.depth);
    const aiCfg = resolveAiConfigFromEnv();
    if (flags.estimate) {
      const git = new GitAdapter(repoPath);
      const isGit = await git.isGitRepo();
      const files = isGit ? await git.listTrackedFiles() : [];
      const est = estimateScanBudget({
        filesCount: Math.max(1, files.length),
        totalBytes: Math.max(4096, files.length * 3200),
        mode,
        auditDepth,
        provider: aiCfg.provider,
        model: aiCfg.model,
        fastModel: aiCfg.fastModel
      });
      console.log(JSON.stringify(est, null, 2));
      return;
    }

    const aiClient = new ByokAiClient(aiCfg);
    const engine = new CodePulseReviewEngine(db);
    const output = await engine.runReview({
      repoId: repo.id,
      repoPath,
      target,
      mode,
      auditDepth,
      executeTests: flags['no-run'] ? false : undefined,
      baseRef: typeof flags.from === 'string' ? flags.from : ctx.baseRef,
      headRef: typeof flags.to === 'string' ? flags.to : ctx.headRef,
      directoryPath: typeof flags.dir === 'string' ? flags.dir : undefined,
      aiClient
    });

    const job = db.createJob({ repoId: repo.id, target, mode, prNumber: ctx.prNumber });
    db.saveFindings(job.id, repo.id, output.findings);
    db.updateJobProgress(job.id, {
      status: 'completed',
      progress: 100,
      verdict: output.verdict,
      mergeGatePassed: output.merge_gate.passed,
      summary: output.summary,
      result: output
    });

    if (typeof flags['save-md'] === 'string' || flags['save-md'] === true) {
      const exportRoot = typeof flags['save-md'] === 'string' ? flags['save-md'] : path.join(repoPath, 'reports');
      await saveMarkdownReport({
        exportRoot,
        output,
        context: { repoName: repo.name, mode, target }
      });
    }

    if (typeof flags['sarif-out'] === 'string' && flags['sarif-out'].trim()) {
      const sarifPath = path.resolve(flags['sarif-out'].trim());
      const sarifText = await renderOutputByFormat(output, 'sarif', { repoName: repo.name, mode, target });
      await fs.mkdir(path.dirname(sarifPath), { recursive: true });
      await fs.writeFile(sarifPath, sarifText + '\n', 'utf8');
    }

    if (flags['post-pr']) {
      let ghOwner = ctx.parsedRemote?.provider === 'github' ? ctx.parsedRemote.owner : undefined;
      let ghRepo = ctx.parsedRemote?.provider === 'github' ? ctx.parsedRemote.repo : undefined;
      let ghPrNumber = ctx.prNumber;
      let eventHeadSha = '';
      if ((!ghOwner || !ghRepo || !ghPrNumber) && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH) {
        const [evOwner, evRepo] = process.env.GITHUB_REPOSITORY.split('/');
        const evRaw = await fs.readFile(process.env.GITHUB_EVENT_PATH, 'utf8').catch(() => '');
        if (evOwner && evRepo && evRaw) {
          try {
            const evJson = JSON.parse(evRaw) as { pull_request?: { number?: number; head?: { sha?: string } }; number?: number };
            ghOwner = ghOwner || evOwner;
            ghRepo = ghRepo || evRepo;
            ghPrNumber = ghPrNumber || evJson.pull_request?.number || evJson.number;
            eventHeadSha = evJson.pull_request?.head?.sha || '';
          } catch {
            // ignore malformed event payload
          }
        }
      }
      if (ghOwner && ghRepo && ghPrNumber) {
        const clientRes = await createRepoOctokitClient({ owner: ghOwner, repo: ghRepo }).catch(() => null);
        if (clientRes?.octokit) {
          const base = typeof flags.from === 'string' ? flags.from : ctx.baseRef || 'origin/main';
          const head = typeof flags.to === 'string' ? flags.to : ctx.headRef || 'HEAD';
          const [shaRes, diffRes, repoCfg] = await Promise.all([
            runCommand('git', ['rev-parse', head], { cwd: repoPath, timeoutMs: 5000 }).catch(() => ({ exitCode: 1, stdout: '', stderr: '', timedOut: false })),
            runCommand('git', ['diff', '--unified=3', `${base}...${head}`], { cwd: repoPath, timeoutMs: 15_000 }).catch(() => ({ exitCode: 1, stdout: '', stderr: '', timedOut: false })),
            loadCodePulseRepoConfig(repoPath).catch(() => null)
          ]);
          const commitSha = eventHeadSha || (shaRes.exitCode === 0 ? shaRes.stdout.trim() : '');
          if (commitSha) {
            const reviewNoise =
              process.env.CODEPULSE_REVIEW_NOISE === 'standard'
                ? 'standard'
                : (repoCfg?.prReview?.reviewNoise ?? 'quiet');
            await publishPrReview({
              octokit: clientRes.octokit,
              owner: ghOwner,
              repo: ghRepo,
              prNumber: ghPrNumber,
              commitSha,
              output,
              prDiffText: diffRes.exitCode === 0 ? diffRes.stdout : '',
              attribution: repoCfg?.attribution,
              maxInlineComments: repoCfg?.prReview?.inlineLimit,
              reviewNoise,
              authMode: clientRes.authMode,
              userToken: clientRes.token
            }).catch((err) => {
              console.error(`Warning: failed to post PR review: ${(err as Error).message}`);
            });
            if (clientRes.token) {
              await postGitHubCheckRun({
                owner: ghOwner,
                repo: ghRepo,
                headSha: commitSha,
                token: clientRes.token,
                name: 'CodePulse Constitution',
                output: {
                  ...output,
                  findings: output.findings.filter(
                    (f) => f.rule_id?.startsWith('CP-CONST-') || f.severity === 'critical'
                  )
                }
              }).catch(() => undefined);
            }
          }
        }
      }
    }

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

    if (!output.merge_gate.passed && flags.wait) {
      process.exitCode = 1;
    }
  } finally {
    db.close();
  }
}
