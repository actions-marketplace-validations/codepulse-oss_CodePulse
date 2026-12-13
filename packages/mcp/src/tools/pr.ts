import path from 'node:path';
import {
  GitAdapter,
  analyzeBehavioralDiff,
  generatePrGuaranteeReceipt,
  maskSecrets,
  renderSarifReport,
  runPrePrFlightCheck,
  saveMarkdownReport,
  type ReviewFinding
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerPrTools(ctx: McpToolContext): void {
  const { db, defaultRepoPath, githubOps, fetchImpl, version, warmIndexedAt, mcpError, resolveRepo, registerTool } = ctx;

  registerTool(
    'export_markdown',
    async ({ jobId, exportDir, filename }: { jobId: string; exportDir: string; filename?: string }) => {
      const job = db.getJob(jobId);
      if (!job?.resultJson) {
        return { isError: true, content: [{ type: 'text', text: `No completed result for job ${jobId}` }] };
      }
      const repo = db.getRepo(job.repoId);
      const writtenPath = await saveMarkdownReport({
        exportRoot: exportDir,
        relativeTarget: filename,
        output: job.resultJson,
        context: {
          repoName: repo?.name ?? 'repo',
          branch: job.headRef ?? 'HEAD',
          prNumber: job.prNumber ?? undefined,
          mode: job.mode,
          target: job.target
        }
      });
      return { content: [{ type: 'text', text: JSON.stringify({ writtenPath }) }] };
    }
  );

  registerTool('list_repos', async () => {
    const repos = db.listRepos();
    return { content: [{ type: 'text', text: JSON.stringify({ count: repos.length, repos }, null, 2) }] };
  });

  registerTool(
    'connect_repo',
    async (args: {
      name?: string;
      localPath?: string;
      githubOwner?: string;
      githubRepo?: string;
      defaultBranch: string;
      sourceType?: 'local' | 'github' | 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea' | 'generic-git';
      autofixEnabled: boolean;
    }) => {
      if (!args.localPath && !(args.githubOwner && args.githubRepo)) {
        return mcpError('Provide localPath or githubOwner + githubRepo.', 'Example: { localPath: "/path/to/repo" } or { githubOwner: "org", githubRepo: "repo" }');
      }
      const absLocal = args.localPath ? path.resolve(args.localPath) : null;
      const name = args.name ?? (absLocal ? path.basename(absLocal) : `${args.githubOwner}/${args.githubRepo}`);
      const repo = db.upsertRepo({
        name,
        localPath: absLocal,
        githubOwner: args.githubOwner ?? null,
        githubRepo: args.githubRepo ?? null,
        defaultBranch: args.defaultBranch,
        authMode: args.githubOwner ? 'pat' : 'local',
        sourceType: args.sourceType ?? (args.githubOwner ? 'github' : 'local'),
        autofixEnabled: args.autofixEnabled
      });
      return { content: [{ type: 'text', text: JSON.stringify({ repo }, null, 2) }] };
    }
  );

  registerTool('remove_repo', async ({ repoId }: { repoId: string }) => {
    const deleted = db.deleteRepo(repoId);
    if (!deleted) {
      return mcpError(`Repository "${repoId}" not found.`, 'Run list_repos first to inspect connected repoId values.');
    }
    warmIndexedAt.delete(repoId);
    return { content: [{ type: 'text', text: JSON.stringify({ deleted: true, repoId }) }] };
  });

  registerTool(
    'list_pull_requests',
    async (args: { repoId?: string; owner?: string; repo?: string }) => {
      const rec = args.repoId ? db.getRepo(args.repoId) : null;
      const owner = args.owner ?? rec?.githubOwner ?? undefined;
      const repoName = args.repo ?? rec?.githubRepo ?? undefined;
      if (!owner || !repoName) {
        return mcpError('owner/repo or connected repoId with githubOwner/githubRepo is required.', 'Call connect_repo or pass owner + repo explicitly.');
      }
      if (githubOps?.listPullRequests) {
        try {
          const pulls = await githubOps.listPullRequests({ owner, repo: repoName });
          return { content: [{ type: 'text', text: JSON.stringify({ owner, repo: repoName, count: pulls.length, pulls }, null, 2) }] };
        } catch (err) {
          return mcpError((err as Error).message, 'Verify GitHub authentication or repository visibility.');
        }
      }
      const headers: Record<string, string> = {
        'User-Agent': `CodePulse-MCP/${version}`,
        Accept: 'application/vnd.github+json'
      };
      if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      const res = await fetchImpl(
        `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/pulls?state=open&per_page=25`,
        { headers, signal: AbortSignal.timeout(8000) }
      );
      if (!res.ok) {
        return mcpError(`GitHub PR list returned HTTP ${res.status}.`, 'Set GITHUB_TOKEN or install CodePulse GitHub App on the repository for private repos.');
      }
      const items = (await res.json()) as Array<{ number: number; title: string; html_url: string; base?: { ref?: string }; head?: { ref?: string } }>;
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                owner,
                repo: repoName,
                count: items.length,
                pulls: items.map((p) => ({
                  number: p.number,
                  title: p.title,
                  baseRef: p.base?.ref ?? 'main',
                  headRef: p.head?.ref ?? '',
                  htmlUrl: p.html_url
                }))
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  registerTool(
    'post_pr_review',
    async (args: {
      repoId?: string;
      owner?: string;
      repo?: string;
      prNumber: number;
      jobId?: string;
      summaryMarkdown?: string;
      inlineComments?: Array<{ path: string; line: number; body: string }>;
      humanConfirmed: boolean;
    }) => {
      const rec = args.repoId ? db.getRepo(args.repoId) : null;
      const owner = args.owner ?? rec?.githubOwner ?? undefined;
      const repoName = args.repo ?? rec?.githubRepo ?? undefined;
      if (!owner || !repoName) {
        return mcpError('owner/repo or connected repoId with githubOwner/githubRepo is required.');
      }
      if (!args.humanConfirmed && !args.jobId) {
        return mcpError('Explicit humanConfirmed=true (or a completed jobId) is required before posting to GitHub.');
      }
      if (githubOps?.postPrReview) {
        try {
          const res = await githubOps.postPrReview({
            owner,
            repo: repoName,
            prNumber: args.prNumber,
            summaryMarkdown: args.summaryMarkdown ?? '',
            inlineComments: args.inlineComments,
            humanConfirmed: args.humanConfirmed,
            jobId: args.jobId,
            repoPath: rec?.localPath ?? undefined
          });
          return { content: [{ type: 'text', text: JSON.stringify({ posted: true, ...res }, null, 2) }] };
        } catch (err) {
          return mcpError((err as Error).message, 'Install CodePulsebot App on the repository or connect a PAT with pull_requests:write scope.');
        }
      }
      if (!process.env.GITHUB_TOKEN || !args.summaryMarkdown) {
        return mcpError('GitHub App ops or GITHUB_TOKEN + summaryMarkdown are required in standalone stdio MCP mode.');
      }
      const res = await fetchImpl(
        `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/${args.prNumber}/comments`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${process.env.GITHUB_TOKEN}`,
            'User-Agent': `CodePulse-MCP/${version}`,
            Accept: 'application/vnd.github+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ body: args.summaryMarkdown }),
          signal: AbortSignal.timeout(10000)
        }
      );
      if (!res.ok) {
        return mcpError(`GitHub PR comment failed (${res.status}): ${await res.text()}`);
      }
      const json = (await res.json()) as { id?: number; html_url?: string };
      return { content: [{ type: 'text', text: JSON.stringify({ posted: true, commentId: json.id, url: json.html_url }, null, 2) }] };
    }
  );

  registerTool(
    'create_fix_pr',
    async (args: {
      repoId?: string;
      repoPath?: string;
      owner?: string;
      repo?: string;
      defaultBranch: string;
      branchName?: string;
      selectedFiles: string[];
      prTitle: string;
      prBody: string;
      commitMessage?: string;
      humanConfirmed: boolean;
    }) => {
      if (!args.humanConfirmed) {
        return mcpError('Explicit humanConfirmed=true is required before creating branches or opening a Pull Request.');
      }
      const rec = args.repoId ? db.getRepo(args.repoId) : null;
      const absRepo = rec?.localPath ?? (args.repoPath ? path.resolve(args.repoPath) : defaultRepoPath);
      const owner = args.owner ?? rec?.githubOwner ?? undefined;
      const repoName = args.repo ?? rec?.githubRepo ?? undefined;
      if (!owner || !repoName) {
        return mcpError('Upstream GitHub owner and repo are required.');
      }
      if (!githubOps?.createFixPr) {
        return mcpError('create_fix_pr requires the CodePulse HTTP server GitHub integration.', 'Start `codepulse ui` and call via `/mcp` or connect GitHub credentials.');
      }
      try {
        const res = await githubOps.createFixPr({
          repoId: rec?.id,
          repoPath: absRepo,
          owner,
          repo: repoName,
          defaultBranch: args.defaultBranch || rec?.defaultBranch || 'main',
          branchName: args.branchName,
          selectedFiles: args.selectedFiles,
          prTitle: args.prTitle,
          prBody: args.prBody,
          commitMessage: args.commitMessage,
          humanConfirmed: true
        });
        return { content: [{ type: 'text', text: JSON.stringify({ contributed: true, ...res }, null, 2) }] };
      } catch (err) {
        return mcpError((err as Error).message, 'Ensure user GitHub PAT/gh CLI auth is connected with public_repo/repo scope.');
      }
    }
  );

  registerTool(
    'draft_pr_feedback',
    async (args: { repoId?: string; jobId?: string; prNumber?: number; findingIds?: string[] }) => {
      const job = args.jobId ? db.getJob(args.jobId) : null;
      const repoId = args.repoId ?? job?.repoId;
      const repo = repoId ? db.getRepo(repoId) : db.listRepos()[0] ?? null;
      if (!repo) return mcpError('Repository or jobId required to draft PR feedback.');
      const allFindings: ReviewFinding[] = job?.resultJson?.findings ?? db.listFindingsForRepo(repo.id);
      const selectedSet = new Set(args.findingIds ?? []);
      const chosen = selectedSet.size > 0 ? allFindings.filter((f) => selectedSet.has(f.id)) : allFindings.slice(0, 12);
      const lines = chosen.map((f) => `- **[${f.severity.toUpperCase()}]** \`${f.file}:${f.line_start}\` — ${f.title}: ${f.patch_suggestion ?? f.body.slice(0, 140)}`);
      const markdown = [
        `## CodePulse Review Draft${args.prNumber ? ` (PR #${args.prNumber})` : ''}`,
        '',
        lines.length > 0 ? lines.join('\n') : '_No open findings selected._'
      ].join('\n');
      const inlineComments = chosen.map((f) => ({
        findingId: f.id,
        path: f.file,
        line: f.line_start,
        side: 'RIGHT' as const,
        body: `**[${f.severity.toUpperCase()}] ${f.title}**\n\n${f.body}${f.patch_suggestion ? `\n\n**Fix:** ${f.patch_suggestion}` : ''}`
      }));
      return {
        content: [{ type: 'text', text: JSON.stringify({ markdown, inlineComments, selectedCount: chosen.length }, null, 2) }]
      };
    }
  );

  registerTool('export_sarif', async ({ jobId }: { jobId: string }) => {
    const job = db.getJob(jobId);
    if (!job?.resultJson) return mcpError(`Completed job "${jobId}" not found.`);
    const repo = db.getRepo(job.repoId);
    const sarif = renderSarifReport(job.resultJson, {
      toolVersion: version,
      repoUri: repo?.githubOwner && repo?.githubRepo ? `https://github.com/${repo.githubOwner}/${repo.githubRepo}` : undefined
    });
    return { content: [{ type: 'text', text: JSON.stringify(sarif, null, 2) }] };
  });

  registerTool('export_pr_receipt', async ({ jobId }: { jobId: string }) => {
    const job = db.getJob(jobId);
    if (!job?.resultJson) return mcpError(`Completed job "${jobId}" not found.`);
    const repo = db.getRepo(job.repoId);
    const receipt = generatePrGuaranteeReceipt({
      repoName: repo?.name ?? 'repository',
      headRef: job.headRef ?? 'HEAD',
      baseRef: job.baseRef ?? undefined,
      output: job.resultJson
    });
    return { content: [{ type: 'text', text: JSON.stringify(receipt, null, 2) }] };
  });

  registerTool(
    'analyze_behavioral_diff',
    async ({ repoPath, repoId, baseRef }: { repoPath?: string; repoId?: string; baseRef?: string }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const abs = repo.localPath ?? defaultRepoPath;
        const git = new GitAdapter(abs);
        const diffFiles = (await git.isGitRepo())
          ? baseRef
            ? await git.getBranchDiff(baseRef, 'HEAD')
            : await git.getLocalUncommittedDiff()
          : [];
        const res = analyzeBehavioralDiff(diffFiles);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'run_pre_pr_check',
    async ({
      repoPath,
      repoId,
      baseRef,
      runSelectiveTests
    }: {
      repoPath?: string;
      repoId?: string;
      baseRef?: string;
      runSelectiveTests?: boolean;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const res = await runPrePrFlightCheck({
          db,
          repoId: repo.id,
          repoPath: repo.localPath ?? defaultRepoPath,
          baseRef,
          runSelectiveTests
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );
}
