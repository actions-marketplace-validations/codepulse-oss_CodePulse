import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import {
  ByokAiClient,
  buildGuidedWalkthrough,
  computePulseScore,
  createPreFixSnapshot,
  generateComplianceEvidenceZip,
  generateExcelAuditWorkbook,
  generateProjectSbom,
  generateScorecardPng,
  isProtectedBranchName,
  loadCodePulseRepoConfig,
  loadSavedBatchAutoFix,
  maskSecrets,
  renderExecutiveAuditHtml,
  renderReviewMarkdown,
  renderSarifReport,
  restorePreFixSnapshot,
  runBatchPrAutoFix,
  runControlledAutoFix,
  saveMarkdownReport,
  type CompliancePackId,
  type ReviewMode
} from '@codepulse-oss/core';
import {
  autoResolveRevalidatedThreads,
  buildEditablePrFeedbackDraft,
  commitAndPushBatchPrFix,
  createOctokitClient,
  forkFixAndOpenContributionPr,
  formatGitHubAuthErrorGuidance,
  listWorkingTreeChanges,
  publishPrReview,
  pushGuardedCommitFixToPrBranch,
  resolveGitHubAuth,
  submitHumanReviewedPrFeedback
} from '@codepulse-oss/github';
import type { WebServerContext } from './context.js';

export function registerExportsAndAutofixRoutes(app: FastifyInstance, ctx: WebServerContext): void {
  const { db, queue, options, appVer, resolveHttpWorkspacePath, resolveRepoOctokit, resolveActiveAiConfig } = ctx;

  // Guided 30-Second PR Walkthrough Order ("Architectural Story Order")
  app.get('/api/jobs/:id/walkthrough', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const uniqueFiles = Array.from(new Set(job.resultJson.findings.map((f) => f.file)));
    const groups = buildGuidedWalkthrough(uniqueFiles);
    return { jobId: id, totalFiles: uniqueFiles.length, groups };
  });

  app.get('/api/jobs/:id/print', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const compliancePacks = db.getSetting<CompliancePackId[]>('audit.compliancePacks', []) ?? [];
    const html = renderExecutiveAuditHtml(job.resultJson, {
      repoName: repo?.name ?? 'repo',
      branch: job.headRef ?? 'HEAD',
      prNumber: job.prNumber ?? undefined,
      mode: job.mode,
      target: job.target,
      createdAt: job.completedAt ?? job.createdAt,
      compliancePacks
    });
    return reply.type('text/html; charset=utf-8').send(html);
  });

  app.post('/api/jobs/:id/export-pdf', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const compliancePacks = db.getSetting<CompliancePackId[]>('audit.compliancePacks', []) ?? [];
    const html = renderExecutiveAuditHtml(job.resultJson, {
      repoName: repo?.name ?? 'repo',
      branch: job.headRef ?? 'HEAD',
      prNumber: job.prNumber ?? undefined,
      mode: job.mode,
      target: job.target,
      createdAt: job.completedAt ?? job.createdAt,
      compliancePacks
    });
    const safeName = `${(repo?.name ?? 'codepulse').replace(/[^A-Za-z0-9._-]+/g, '-')}-${job.mode}-${new Date().toISOString().slice(0, 10)}.pdf`;
    if (options.desktopBridge?.exportPdf) {
      const pdfRes = await options.desktopBridge.exportPdf(html, safeName);
      if (pdfRes.saved) {
        void queue.telemetry
          .recordAndFlush({ eventType: 'report_exported', appVersion: appVer, reportFormat: 'pdf' })
          .catch(() => undefined);
      }
      return { ...pdfRes, printUrl: `/api/jobs/${encodeURIComponent(id)}/print` };
    }
    return { saved: false, fallbackPrint: true, printUrl: `/api/jobs/${encodeURIComponent(id)}/print` };
  });

  app.get('/api/jobs/:id/markdown', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const md = renderReviewMarkdown(job.resultJson, {
      repoName: repo?.name ?? 'repo',
      branch: job.headRef ?? 'HEAD',
      prNumber: job.prNumber ?? undefined,
      mode: job.mode,
      target: job.target,
      createdAt: job.completedAt ?? job.createdAt
    });
    return { markdown: md };
  });

  app.get('/api/jobs/:id/scorecard.png', async (request, reply) => {
    const { id } = request.params as { id: string };
    const q = request.query as { lang?: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const open = job.resultJson.findings.filter(
      (f) => f.status !== 'dismissed' && f.status !== 'verified_fixed' && f.status !== 'suppressed'
    );
    const openCounts = {
      critical: open.filter((f) => f.severity === 'critical').length,
      high: open.filter((f) => f.severity === 'high').length,
      medium: open.filter((f) => f.severity === 'medium').length,
      low: open.filter((f) => f.severity === 'low').length
    };
    const pulseScore = computePulseScore(openCounts);
    const png = await generateScorecardPng({
      repoName: repo?.name ?? 'CodePulse Workspace',
      pulseScore,
      verdict: job.resultJson.verdict,
      openCounts,
      mode: job.mode,
      language: q.lang === 'ar' ? 'ar' : 'en'
    });
    return reply.type('image/png').send(png);
  });

  app.get('/api/jobs/:id/export.xlsx', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const sbomRes = repo?.localPath
      ? await generateProjectSbom({ repoPath: repo.localPath, repoName: repo.name, format: 'cyclonedx' }).catch(() => null)
      : null;
    const xlsxBuf = await generateExcelAuditWorkbook({
      repoName: repo?.name ?? 'workspace',
      jobId: job.id,
      mode: job.mode,
      output: job.resultJson,
      sbom: sbomRes ? { components: sbomRes.components, licenseConflicts: sbomRes.licenseConflicts } : null
    });
    const safeName = `${(repo?.name ?? 'codepulse').replace(/[^A-Za-z0-9._-]+/g, '-')}-findings.xlsx`;
    return reply
      .header('Content-Disposition', `attachment; filename="${safeName}"`)
      .type('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
      .send(xlsxBuf);
  });

  app.get('/api/jobs/:id/compliance-pack.zip', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const repoName = repo?.name ?? 'workspace';
    const md = renderReviewMarkdown(job.resultJson, {
      repoName,
      branch: job.headRef ?? 'HEAD',
      prNumber: job.prNumber ?? undefined,
      mode: job.mode,
      target: job.target,
      createdAt: job.completedAt ?? job.createdAt
    });
    const sarifDoc = renderSarifReport(job.resultJson, {
      toolVersion: appVer,
      repoUri: repo?.githubOwner && repo?.githubRepo ? `https://github.com/${repo.githubOwner}/${repo.githubRepo}` : undefined
    });
    const sbomRes = repo?.localPath
      ? await generateProjectSbom({ repoPath: repo.localPath, repoName, format: 'cyclonedx' }).catch(() => null)
      : null;
    const excelBuffer = await generateExcelAuditWorkbook({
      repoName,
      jobId: job.id,
      mode: job.mode,
      output: job.resultJson,
      sbom: sbomRes ? { components: sbomRes.components, licenseConflicts: sbomRes.licenseConflicts } : null
    }).catch(() => undefined);
    const zipBuf = await generateComplianceEvidenceZip({
      repoName,
      markdownReport: md,
      sarifDoc,
      sbomJson: sbomRes?.serializedJson,
      sbomFormat: 'cyclonedx',
      excelBuffer
    });
    const safeName = `${repoName.replace(/[^A-Za-z0-9._-]+/g, '-')}-compliance-pack.zip`;
    return reply
      .header('Content-Disposition', `attachment; filename="${safeName}"`)
      .type('application/zip')
      .send(zipBuf);
  });

  app.post('/api/jobs/:id/export-md', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body ?? {}) as { exportDir?: string; filename?: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    const rule = db.getOutputRuleForRepo(job.repoId);
    const baseWorkspace = repo?.localPath ?? process.cwd();
    const rawExportDir = body.exportDir ?? rule?.exportDir ?? process.env.CODEPULSE_EXPORT_ROOT ?? path.join(baseWorkspace, 'reports');
    let exportDir: string;
    try {
      const candidateAbs = path.isAbsolute(rawExportDir) ? rawExportDir : path.resolve(baseWorkspace, rawExportDir);
      exportDir = resolveHttpWorkspacePath(candidateAbs, repo?.localPath) ?? path.join(baseWorkspace, 'reports');
    } catch (err) {
      return reply.code(403).send({ error: (err as Error).message });
    }

    try {
      const writtenPath = await saveMarkdownReport({
        exportRoot: exportDir,
        relativeTarget: body.filename,
        filenameTemplate: rule?.filenameTemplate,
        output: job.resultJson,
        context: {
          repoName: repo?.name ?? 'repo',
          branch: job.headRef ?? 'HEAD',
          prNumber: job.prNumber ?? undefined,
          mode: job.mode,
          target: job.target
        }
      });
      void queue.telemetry
        .recordAndFlush({ eventType: 'report_exported', appVersion: appVer, reportFormat: 'md' })
        .catch(() => undefined);
      return { writtenPath };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/jobs/:id/github', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body ?? {}) as { prNumber?: number };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const repo = db.getRepo(job.repoId);
    if (!repo?.githubOwner || !repo?.githubRepo) {
      return reply.code(400).send({ error: 'Repository has no GitHub owner/repo configured' });
    }
    const prNumber = body.prNumber ?? job.prNumber;
    if (!prNumber) return reply.code(400).send({ error: 'prNumber is required' });

    const auth = await resolveGitHubAuth();
    if (!auth) return reply.code(400).send({ error: 'GitHub PAT or App credentials not configured' });
    const octokit = await createOctokitClient(auth);
    const pr = await octokit.pulls.get({ owner: repo.githubOwner, repo: repo.githubRepo, pull_number: prNumber });
    const diffRes = await octokit.pulls.get({
      owner: repo.githubOwner,
      repo: repo.githubRepo,
      pull_number: prNumber,
      mediaType: { format: 'diff' }
    });
    const repoCfg = await loadCodePulseRepoConfig(repo.localPath ?? process.cwd());
    const published = await publishPrReview({
      octokit,
      owner: repo.githubOwner,
      repo: repo.githubRepo,
      prNumber,
      commitSha: pr.data.head.sha,
      output: job.resultJson,
      prDiffText: String(diffRes.data),
      attribution: repoCfg.attribution
    });
    return { published };
  });

  // --- Auto-Fix, Patch Snapshots & Revalidate ---
  app.post('/api/findings/:id/autofix', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body ?? {}) as {
      optIn?: boolean;
      manualPatchedContent?: string;
      snippetStartLine?: number;
      snippetEndLine?: number;
      selectedHunkIndices?: number[];
    };
    const finding = db.getFinding(id);
    if (!finding) return reply.code(404).send({ error: 'Finding not found' });
    const repo = db.getRepo(finding.repoId);
    if (!repo?.localPath) return reply.code(400).send({ error: 'Repo has no localPath' });

    try {
      const snapshot = await createPreFixSnapshot(repo.localPath, finding.file).catch(() => null);
      const autofixRouting = db.getSetting<{ autofixProfileId?: string }>('ai.stageRouting', {}) ?? {};
      const aiClient = new ByokAiClient(
        resolveActiveAiConfig(autofixRouting.autofixProfileId ? { profileId: autofixRouting.autofixProfileId } : undefined)
      );
      const attempt = await runControlledAutoFix(db, {
        repoId: repo.id,
        repoPath: repo.localPath,
        findingId: id,
        optIn: body.optIn,
        aiClient,
        manualPatchedContent: body.manualPatchedContent,
        snippetStartLine: body.snippetStartLine,
        snippetEndLine: body.snippetEndLine,
        selectedHunkIndices: body.selectedHunkIndices
      });
      return { attempt, snapshotId: snapshot?.snapshotId ?? null };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/autofix/snapshot', async (request, reply) => {
    const body = (request.body ?? {}) as { repoId?: string; file?: string };
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath || !body.file) return reply.code(400).send({ error: 'repoId and file required' });
    try {
      const snapshot = await createPreFixSnapshot(repo.localPath, body.file);
      return snapshot;
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/autofix/undo', async (request, reply) => {
    const body = (request.body ?? {}) as { repoId?: string; snapshotId?: string };
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath || !body.snapshotId) return reply.code(400).send({ error: 'repoId and snapshotId required' });
    try {
      return await restorePreFixSnapshot(repo.localPath, body.snapshotId);
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/prs/:prNumber/autofix-batch', async (request, reply) => {
    const { prNumber } = request.params as { prNumber: string };
    const prNum = Number(prNumber);
    if (!Number.isInteger(prNum) || prNum <= 0) {
      return reply.code(400).send({ error: 'Invalid pull request number' });
    }
    const body = (request.body ?? {}) as {
      repoId?: string;
      jobId?: string;
      findingIds?: string[];
      mode?: 'blockers' | 'selected';
      headRef?: string;
      optIn?: boolean;
      validationCommand?: string[];
    };
    const job = body.jobId ? db.getJob(body.jobId) : null;
    const repo = body.repoId ? db.getRepo(body.repoId) : job ? db.getRepo(job.repoId) : null;
    if (!repo?.localPath || !job) {
      return reply.code(400).send({ error: 'Valid repoId (with localPath) and jobId are required for batch PR auto-fix.' });
    }

    let headRef = (body.headRef ?? job.headRef ?? '').trim();
    let isForkReadOnly = false;
    if (repo.githubOwner && repo.githubRepo && !options.skipRemoteSync) {
      const ghClient = await resolveRepoOctokit({ owner: repo.githubOwner, repo: repo.githubRepo });
      if (ghClient) {
        try {
          const prRes = await ghClient.octokit.pulls.get({
            owner: repo.githubOwner,
            repo: repo.githubRepo,
            pull_number: prNum
          });
          if (!headRef || headRef.startsWith('origin/pr-')) {
            headRef = prRes.data.head.ref;
          }
          const isFork = Boolean(prRes.data.head.repo?.fork && prRes.data.head.repo.full_name !== prRes.data.base.repo.full_name);
          if (isFork && prRes.data.maintainer_can_modify === false) {
            isForkReadOnly = true;
          }
        } catch {
          // Proceed with local branch ref
        }
      }
    }

    if (headRef && isProtectedBranchName(headRef, repo.defaultBranch)) {
      return reply.code(400).send({
        error: `Refusing batch PR Auto-Fix on protected branch "${headRef}".`
      });
    }

    try {
      const aiClient = new ByokAiClient(resolveActiveAiConfig());
      const manifest = await runBatchPrAutoFix(db, {
        repoId: repo.id,
        repoPath: repo.localPath,
        jobId: job.id,
        findingIds: body.findingIds,
        mode: body.mode ?? (body.findingIds?.length ? 'selected' : 'blockers'),
        headRef: headRef || 'HEAD',
        defaultBranch: repo.defaultBranch,
        isForkReadOnly,
        optIn: body.optIn,
        validationCommand: body.validationCommand,
        aiClient
      });
      return {
        ok: true,
        ...manifest,
        defaultCommitMessage: `fix(codepulse): resolve ${manifest.totalFixed} verified blocker(s) in PR #${prNum}`
      };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/prs/:prNumber/commit-and-rescan', async (request, reply) => {
    const { prNumber } = request.params as { prNumber: string };
    const prNum = Number(prNumber);
    if (!Number.isInteger(prNum) || prNum <= 0) {
      return reply.code(400).send({ error: 'Invalid pull request number' });
    }
    const body = (request.body ?? {}) as {
      repoId?: string;
      batchId?: string;
      headRef?: string;
      commitMessage?: string;
      humanConfirmed?: boolean;
      autoRescan?: boolean;
      skipRemotePush?: boolean;
    };
    if (!body.humanConfirmed) {
      return reply.code(400).send({ error: 'Explicit humanConfirmed: true is required before committing & pushing to a PR branch.' });
    }
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath || !body.batchId) {
      return reply.code(400).send({ error: 'repoId and batchId are required.' });
    }

    let manifest;
    try {
      manifest = await loadSavedBatchAutoFix(repo.localPath, body.batchId);
    } catch (err) {
      return reply.code(404).send({ error: (err as Error).message });
    }

    let headRef = (body.headRef || manifest.headRef || '').trim();
    const ghClient =
      repo.githubOwner && repo.githubRepo
        ? await resolveRepoOctokit({ preferUserAuth: true, owner: repo.githubOwner, repo: repo.githubRepo })
        : null;
    if ((!headRef || headRef === 'HEAD' || /^pr-\d+$/i.test(headRef)) && ghClient && repo.githubOwner && repo.githubRepo) {
      try {
        const prRes = await ghClient.octokit.pulls.get({
          owner: repo.githubOwner,
          repo: repo.githubRepo,
          pull_number: prNum
        });
        headRef = prRes.data.head.ref;
      } catch {
        // Use local headRef
      }
    }

    if (!headRef || isProtectedBranchName(headRef, repo.defaultBranch)) {
      return reply.code(400).send({
        error: `Blocked atomic PR commit: refusing to commit or push to protected branch "${headRef || 'main'}".`
      });
    }

    const commitMessage =
      body.commitMessage?.trim() ||
      `fix(codepulse): resolve ${manifest.totalFixed} verified blocker(s) in PR #${prNum}`;

    const commitRes = await commitAndPushBatchPrFix({
      repoPath: repo.localPath,
      headRef,
      defaultBranch: repo.defaultBranch,
      modifiedFiles: manifest.modifiedFiles,
      commitMessage,
      humanConfirmed: true,
      token: ghClient?.token,
      skipRemotePush: Boolean(body.skipRemotePush ?? options.skipRemoteSync)
    });

    if (!commitRes.allowed || !commitRes.committed) {
      return reply.code(commitRes.allowed ? 500 : 400).send({ error: commitRes.reason, ...commitRes });
    }

    for (const fid of manifest.fixedFindingIds) {
      db.updateFindingStatus(fid, 'verified_fixed');
    }

    const resolved = await autoResolveRevalidatedThreads({
      db,
      octokit: ghClient?.octokit,
      repoId: repo.id,
      owner: repo.githubOwner ?? undefined,
      repo: repo.githubRepo ?? undefined,
      prNumber: prNum,
      verifiedFixedIds: manifest.fixedFindingIds
    });

    if (commitRes.prevHeadSha) {
      db.upsertPrReviewCheckpoint({
        repoId: repo.id,
        prNumber: prNum,
        baseRef: repo.defaultBranch || 'main',
        lastReviewedHeadSha: commitRes.prevHeadSha,
        lastReviewedJobId: manifest.jobId
      });
    }

    let rescanJobId: string | null = null;
    if (body.autoRescan !== false && commitRes.commitSha) {
      const prevJob = db.getJob(manifest.jobId);
      const rescanJob = queue.enqueueScan({
        repoId: repo.id,
        repoPath: repo.localPath,
        target: 'pr',
        mode: (prevJob?.mode as ReviewMode | undefined) ?? 'debate',
        prNumber: prNum,
        prScope: 'auto_incremental',
        baseRef: repo.defaultBranch || 'main',
        headRef: commitRes.commitSha
      });
      rescanJobId = rescanJob.id;
    }

    return {
      ok: true,
      ...commitRes,
      resolvedThreadIds: resolved.resolvedThreadIds,
      repliedCommentsCount: resolved.repliedCommentsCount,
      rescanJobId
    };
  });

  // --- Responsible Open-Source Contributor Mode (Draft/Submit PR Feedback + Fork & Open PR) ---
  app.get('/api/repos/:id/working-changes', async (request, reply) => {
    const { id } = request.params as { id: string };
    const repo = db.getRepo(id);
    if (!repo?.localPath) return reply.code(404).send({ error: 'Repository with localPath not found' });
    try {
      const changes = await listWorkingTreeChanges(repo.localPath);
      const attempts = db.listPatchAttempts(repo.id);
      const findings = db.listFindingsForRepo(repo.id);
      const findingById = new Map(findings.map((f) => [f.id, f]));
      const annotated = changes.map((c) => {
        const matchedAttempt = attempts.find((a) => {
          const f = findingById.get(a.findingId);
          return f && f.file.replace(/\\/g, '/') === c.file;
        });
        return {
          ...c,
          patchStatus: matchedAttempt?.status ?? 'modified',
          checksPassed: matchedAttempt?.checksPassed ?? false,
          checksOutput: matchedAttempt?.checksOutput ?? null
        };
      });
      return {
        repoId: repo.id,
        upstreamOwner: repo.githubOwner,
        upstreamRepo: repo.githubRepo,
        defaultBranch: repo.defaultBranch,
        isOwnedByUser: repo.isOwnedByUser,
        changes: annotated
      };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.post('/api/github/draft-pr-feedback', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      jobId?: string;
      prNumber?: number;
      findingIds?: string[];
    };
    const job = body.jobId ? db.getJob(body.jobId) : null;
    const repoId = body.repoId ?? job?.repoId;
    const repo = repoId ? db.getRepo(repoId) : null;
    if (!repo) return reply.code(404).send({ error: 'Repository not found' });

    const allFindings = job?.resultJson?.findings ?? db.listFindingsForRepo(repo.id);
    const selectedSet = new Set(body.findingIds ?? []);
    const chosen = selectedSet.size > 0 ? allFindings.filter((f) => selectedSet.has(f.id)) : allFindings.slice(0, 10);

    const draft = buildEditablePrFeedbackDraft({
      owner: repo.githubOwner ?? repo.name.split('/')[0] ?? 'upstream',
      repo: repo.githubRepo ?? repo.name.split('/')[1] ?? repo.name,
      prNumber: body.prNumber ?? job?.prNumber ?? undefined,
      findings: chosen
    });
    return draft;
  });

  app.post('/api/github/submit-pr-feedback', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      prNumber?: number;
      summaryMarkdown?: string;
      inlineComments?: Array<{ path: string; line: number; body: string }>;
      humanConfirmed?: boolean;
    };
    if (!body.humanConfirmed) {
      return reply.code(400).send({ error: 'Explicit human confirmation (`humanConfirmed: true`) is required.' });
    }
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.githubOwner || !repo?.githubRepo) {
      return reply.code(400).send({ error: 'Repository GitHub owner/repo metadata is required.' });
    }
    if (!body.prNumber || body.prNumber < 1) {
      return reply.code(400).send({ error: 'Valid prNumber is required to post PR review.' });
    }
    const ghClient = await resolveRepoOctokit({ owner: repo.githubOwner, repo: repo.githubRepo });
    if (!ghClient) {
      return reply.code(401).send({ errorCode: 'GITHUB_AUTH_REQUIRED', error: 'Connect GitHub (Device Flow / PAT) to post feedback via your account, or use Copy Markdown Review.' });
    }
    try {
      const res = await submitHumanReviewedPrFeedback({
        octokit: ghClient.octokit,
        owner: repo.githubOwner,
        repo: repo.githubRepo,
        prNumber: body.prNumber,
        summaryMarkdown: body.summaryMarkdown ?? '',
        inlineComments: body.inlineComments ?? [],
        humanConfirmed: true
      });
      return { posted: true, ...res };
    } catch (err) {
      return reply.code(400).send({ error: formatGitHubAuthErrorGuidance(maskSecrets((err as Error).message), { owner: repo.githubOwner, repo: repo.githubRepo }) });
    }
  });

  app.post('/api/github/contribute-pr', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      selectedFiles?: string[];
      branchName?: string;
      prTitle?: string;
      prBody?: string;
      commitMessage?: string;
      humanConfirmed?: boolean;
    };
    if (!body.humanConfirmed) {
      return reply.code(400).send({ error: 'Explicit human confirmation (`humanConfirmed: true`) is required before forking and opening a PR.' });
    }
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo?.localPath || !repo.githubOwner || !repo.githubRepo) {
      return reply.code(400).send({ error: 'Repository local clone and upstream GitHub owner/repo are required.' });
    }
    const ghClient = await resolveRepoOctokit({ preferUserAuth: true, owner: repo.githubOwner, repo: repo.githubRepo });
    if (!ghClient) {
      return reply.code(401).send({ errorCode: 'GITHUB_AUTH_REQUIRED', error: 'Connect your GitHub account (Device Flow or PAT) to fork & open a Pull Request.' });
    }
    try {
      const result = await forkFixAndOpenContributionPr({
        octokit: ghClient.octokit,
        repoPath: repo.localPath,
        upstreamOwner: repo.githubOwner,
        upstreamRepo: repo.githubRepo,
        defaultBranch: repo.defaultBranch || 'main',
        branchName: body.branchName,
        selectedFiles: body.selectedFiles ?? [],
        prTitle: body.prTitle ?? '',
        prBody: body.prBody ?? '',
        commitMessage: body.commitMessage,
        token: ghClient.token,
        humanConfirmed: true,
        waitForkReadyMs: options.octokitOverride ? 0 : 20_000
      });
      return { contributed: true, ...result };
    } catch (err) {
      return reply.code(400).send({ error: formatGitHubAuthErrorGuidance(maskSecrets((err as Error).message), { owner: repo.githubOwner, repo: repo.githubRepo }) });
    }
  });

  app.post('/api/findings/:id/commit-fix', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body ?? {}) as { headRef?: string; optInPush?: boolean; commitMessage?: string };
    const finding = db.getFinding(id);
    if (!finding) return reply.code(404).send({ error: 'Finding not found' });
    const repo = db.getRepo(finding.repoId);
    if (!repo?.localPath) return reply.code(400).send({ error: 'Repo has no localPath' });
    const job = db.getJob(finding.jobId);
    const headRef = body.headRef || job?.headRef || '';
    const res = await pushGuardedCommitFixToPrBranch({
      repoPath: repo.localPath,
      headRef,
      defaultBranch: repo.defaultBranch,
      findingId: id,
      commitMessage: body.commitMessage,
      optInPush: Boolean(body.optInPush)
    });
    return res.allowed ? res : reply.code(400).send(res);
  });
}
