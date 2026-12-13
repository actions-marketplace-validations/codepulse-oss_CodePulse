import {
  ByokAiClient,
  resolveAiConfigFromEnv,
  revalidateFindings,
  verifyRuntimeAndTests,
  type AuditDepth,
  type FindingSeverity,
  type ReviewMode,
  type ReviewTarget
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerScanTools(ctx: McpToolContext): void {
  const { db, queue, defaultRepoPath, githubOps, mcpError, resolveRepo, ensureGraphIndexed, registerTool } = ctx;

  registerTool(
    'start_scan',
    async (args: {
      target: ReviewTarget;
      mode: ReviewMode;
      auditDepth?: AuditDepth;
      repoPath?: string;
      repoId?: string;
      baseRef?: string;
      headRef?: string;
      prNumber?: number;
      directoryPath?: string;
      executeTests?: boolean;
      profileId?: string;
      discoveryProfileId?: string;
      verifierProfileId?: string;
      postToGithub?: boolean;
    }) => {
      const repo = resolveRepo(args.repoPath, args.repoId);
      const effectiveTarget = args.target;
      const job = queue.enqueueScan({
        repoId: repo.id,
        repoPath: repo.localPath ?? defaultRepoPath,
        target: effectiveTarget,
        mode: args.mode,
        auditDepth: args.auditDepth,
        baseRef: args.baseRef,
        headRef: args.headRef,
        prNumber: args.prNumber,
        directoryPath: args.directoryPath,
        executeTests: args.executeTests,
        profileId: args.profileId,
        discoveryProfileId: args.discoveryProfileId,
        verifierProfileId: args.verifierProfileId
      });
      if (
        args.postToGithub &&
        effectiveTarget === 'pr' &&
        args.prNumber &&
        repo.githubOwner &&
        repo.githubRepo &&
        githubOps?.publishJobPrReview
      ) {
        void githubOps
          .publishJobPrReview({
            jobId: job.id,
            owner: repo.githubOwner,
            repo: repo.githubRepo,
            prNumber: args.prNumber,
            repoPath: repo.localPath ?? undefined
          })
          .catch(() => undefined);
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ jobId: job.id, status: job.status, repoId: repo.id }) }]
      };
    }
  );

  registerTool('wait_for_scan', async ({ jobId, timeoutMs }: { jobId: string; timeoutMs: number }) => {
    const finished = await queue.waitForJob(jobId, timeoutMs);
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            jobId: finished.id,
            status: finished.status,
            verdict: finished.verdict,
            merge_gate_passed: finished.mergeGatePassed,
            summary: finished.summary,
            error: finished.errorMessage
          })
        }
      ]
    };
  });

  registerTool(
    'get_scan_result',
    async ({ jobId, minSeverity, onlyOpen }: { jobId: string; minSeverity?: FindingSeverity; onlyOpen: boolean }) => {
      const job = db.getJob(jobId);
      if (!job) {
        return { isError: true, content: [{ type: 'text', text: `Job not found: ${jobId}` }] };
      }
      if (!job.resultJson) {
        return {
          content: [
            { type: 'text', text: JSON.stringify({ jobId, status: job.status, progress: job.progress, step: job.currentStep }) }
          ]
        };
      }
      const sevWeight: Record<FindingSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      const minW = minSeverity ? sevWeight[minSeverity] : 1;
      const filteredFindings = job.resultJson.findings.filter(
        (f) => sevWeight[f.severity] >= minW && (!onlyOpen || (f.status !== 'verified_fixed' && f.status !== 'dismissed'))
      );
      return {
        content: [{ type: 'text', text: JSON.stringify({ ...job.resultJson, findings: filteredFindings }, null, 2) }]
      };
    }
  );

  registerTool(
    'revalidate_findings',
    async (args: {
      target: ReviewTarget;
      repoPath?: string;
      baseScanId?: string;
      findingIds?: string[];
      baseRef?: string;
      headRef?: string;
    }) => {
      const repo = resolveRepo(args.repoPath);
      const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
      const res = await revalidateFindings(db, {
        repoId: repo.id,
        repoPath: repo.localPath ?? defaultRepoPath,
        target: args.target,
        baseScanId: args.baseScanId,
        findingIds: args.findingIds,
        baseRef: args.baseRef,
        headRef: args.headRef,
        aiClient
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }]
      };
    }
  );

  registerTool('scan_main_branch', async ({ repoPath, wait }: { repoPath?: string; wait: boolean }) => {
    const repo = resolveRepo(repoPath);
    const job = queue.enqueueScan({
      repoId: repo.id,
      repoPath: repo.localPath ?? defaultRepoPath,
      target: 'main_full',
      mode: 'deep'
    });
    if (!wait) {
      return { content: [{ type: 'text', text: JSON.stringify({ jobId: job.id, status: job.status }) }] };
    }
    const done = await queue.waitForJob(job.id);
    return { content: [{ type: 'text', text: JSON.stringify(done.resultJson ?? done, null, 2) }] };
  });

  registerTool(
    'verify_runtime_and_tests',
    async ({
      repoPath,
      targetUrl,
      passiveDast,
      changedFiles
    }: {
      repoPath?: string;
      targetUrl?: string;
      passiveDast: boolean;
      changedFiles?: string[];
    }) => {
      const repo = resolveRepo(repoPath);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const res = await verifyRuntimeAndTests({
        repoPath: absRepo,
        nodes: db.getAstNodesForRepo(repo.id),
        edges: db.getAstEdgesForRepo(repo.id),
        targetUrl,
        passiveDast,
        changedFiles
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }]
      };
    }
  );

  registerTool(
    'list_jobs',
    async ({ repoId, status, limit }: { repoId?: string; status?: string; limit: number }) => {
      let jobs = db.listJobs(Math.max(limit, 50));
      if (repoId) jobs = jobs.filter((j) => j.repoId === repoId);
      if (status) jobs = jobs.filter((j) => j.status === status);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                count: jobs.slice(0, limit).length,
                activeCount: queue.getActiveCount(),
                pendingCount: queue.getPendingCount(),
                jobs: jobs.slice(0, limit).map((j) => ({
                  id: j.id,
                  repoId: j.repoId,
                  target: j.target,
                  mode: j.mode,
                  status: j.status,
                  progress: j.progress,
                  currentStep: j.currentStep,
                  verdict: j.verdict,
                  mergeGatePassed: j.mergeGatePassed,
                  createdAt: j.createdAt,
                  completedAt: j.completedAt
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

  registerTool('get_job_status', async ({ jobId }: { jobId: string }) => {
    const job = db.getJob(jobId);
    if (!job) return mcpError(`Job "${jobId}" not found.`, 'Use list_jobs to inspect active and historical jobs.');
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              jobId: job.id,
              repoId: job.repoId,
              status: job.status,
              progress: job.progress,
              currentStep: job.currentStep,
              verdict: job.verdict,
              mergeGatePassed: job.mergeGatePassed,
              summary: job.summary,
              errorMessage: job.errorMessage,
              pipelineMetrics: job.resultJson?.pipelineMetrics ?? null
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool('cancel_job', async ({ jobId }: { jobId: string }) => {
    const job = queue.cancelJob(jobId);
    if (!job) return mcpError(`Job "${jobId}" not found.`);
    return { content: [{ type: 'text', text: JSON.stringify({ jobId: job.id, status: job.status }) }] };
  });

  registerTool('retry_job', async ({ jobId }: { jobId: string }) => {
    const prev = db.getJob(jobId);
    if (!prev) return mcpError(`Job "${jobId}" not found.`);
    const repo = db.getRepo(prev.repoId);
    if (!repo?.localPath) return mcpError(`Repository "${prev.repoId}" has no localPath available for retry.`);
    const retried = queue.enqueueScan({
      repoId: repo.id,
      repoPath: repo.localPath,
      target: prev.target as ReviewTarget,
      mode: prev.mode as ReviewMode,
      baseRef: prev.baseRef ?? undefined,
      headRef: prev.headRef ?? undefined,
      prNumber: prev.prNumber ?? undefined
    });
    return { content: [{ type: 'text', text: JSON.stringify({ jobId: retried.id, status: retried.status, retriedFrom: jobId }) }] };
  });

  registerTool(
    'compare_models_scan',
    async (args: {
      profileIds: string[];
      verifierProfileId?: string;
      target: ReviewTarget;
      mode: ReviewMode;
      repoPath?: string;
      repoId?: string;
      baseRef?: string;
      headRef?: string;
      prNumber?: number;
    }) => {
      const uniqueIds = Array.from(new Set(args.profileIds.map((x) => x.trim()).filter(Boolean)));
      if (uniqueIds.length < 2) {
        return mcpError('Provide at least 2 distinct AI profile IDs in profileIds.', 'Call list_ai_profiles to view configured profiles.');
      }
      const repo = resolveRepo(args.repoPath, args.repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      const compareGroupId = `cmp-${Date.now().toString(36)}`;
      const jobs = uniqueIds.map((pid) =>
        queue.enqueueScan({
          repoId: repo.id,
          repoPath: absRepo,
          target: args.target,
          mode: args.mode,
          baseRef: args.baseRef,
          headRef: args.headRef,
          prNumber: args.prNumber,
          profileId: pid,
          discoveryProfileId: pid,
          ...(args.verifierProfileId ? { verifierProfileId: args.verifierProfileId } : {})
        })
      );
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              { compareGroupId, repoId: repo.id, jobs: jobs.map((j) => ({ id: j.id, status: j.status, currentStep: j.currentStep })) },
              null,
              2
            )
          }
        ]
      };
    }
  );
}
