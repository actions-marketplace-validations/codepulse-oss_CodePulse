import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyRateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import fastifyWebsocket from '@fastify/websocket';
import {
  ByokAiClient,
  COMPLIANCE_PACKS,
  CURATED_AI_MODELS,
  CodePulseDatabase,
  DEFAULT_MODELS_BY_PROVIDER,
  GitAdapter,
  TreeSitterGraphIndexer,
  addIgnoredPattern,
  analyzeDeadCodeAndUnusedDeps,
  applyAstGrepFix,
  auditSupplyChainTrust,
  buildGuidedWalkthrough,
  buildStandaloneHtmlReport,
  computeHotspotMatrix,
  computePulseScore,
  computeScanDiff,
  computeWeightedPageRank,
  createPreFixSnapshot,
  detectArchitectureLayerViolations,
  estimateScanBudget,
  estimateScanPreFlight,
  explainFindingLikeImNew,
  fetchOfficialCveRecord,
  generateComplianceEvidenceZip,
  generateExcelAuditWorkbook,
  generateProjectDocs,
  generateProjectSbom,
  generateScorecardPng,
  generateSeoGeoAssetsForRepo,
  generateSmartContextPack,
  generateUnitTestsForTarget,
  getRepoHookStatus,
  getSymbolCallHierarchy,
  installGitHooks,
  isInsideFsDir,
  isProtectedBranchName,
  isSameFsPath,
  loadAstGrepRules,
  loadCachedProjectDocs,
  loadCodePulseRepoConfig,
  loadFeedbackMemory,
  loadSavedBatchAutoFix,
  maskSecrets,
  persistEnvVariables,
  rankComplexityHotspots,
  readCodePulseIgnore,
  removeBaselineSuppression,
  removeIgnoredPattern,
  renderExecutiveAuditHtml,
  renderRepoPageRankMap,
  renderReviewMarkdown,
  renderSarifReport,
  resolveAiConfigFromEnv,
  restorePreFixSnapshot,
  revalidateFindings,
  runAstGrepRulesOnFile,
  runBatchPrAutoFix,
  runCommand,
  runControlledAutoFix,
  runCrossLayerDriftRadar,
  runLiveRuntimeAccessibilityAndSeoAudit,
  saveMarkdownReport,
  scanGitHistoryForSecrets,
  scanSecretsWithRegistry,
  scanSeoAndGeo,
  testAstGrepPatternOnRepo,
  uninstallGitHooks,
  upsertBaselineSuppression,
  verifyTeamBaseline,
  writeCodePulseIgnore,
  writeFileAtomic,
  type AiProfileRecord,
  type AiProviderConfig,
  type AiProviderKind,
  type CompliancePackId,
  type ReviewMode,
  type ReviewTarget
} from '@codepulse-oss/core';
import type { Octokit } from '@octokit/rest';
import {
  GitHubRepoPoller,
  UniversalForgePoller,
  answerNaturalLanguagePrQuestion,
  babysitPrThreads,
  autoResolveRevalidatedThreads,
  buildEditablePrFeedbackDraft,
  buildGitHubAppManifest,
  checkGitHubRepoOwnership,
  diagnoseFailedPrChecks,
  computePrReviewMetrics,
  createOctokitClient,
  createWebhookRouter,
  detectStackedPrChains,
  ensureManagedRepoClone,
  exchangeGitHubAppManifestCode,
  fetchPublicPrMetadata,
  forkFixAndOpenContributionPr,
  formatGitHubAuthErrorGuidance,
  getForgeProvider,
  listAccessibleBitbucketRepos,
  listAccessibleGitHubRepos,
  listAccessibleGitLabProjects,
  listOpenPullRequests,
  listWorkingTreeChanges,
  parsePublicRepoInput,
  persistGitHubAppCredentialsToEnv,
  pollGitHubDeviceFlow,
  publishPrReview,
  pushGuardedCommitFixToPrBranch,
  commitAndPushBatchPrFix,
  renderGitHubManifestRedirectHtml,
  resolveGitHubAuth,
  startGitHubDeviceFlow,
  submitHumanReviewedPrFeedback,
  verifyGitHubWebhookSignature,
  type GitForgeId,
  type PrEventTrigger
} from '@codepulse-oss/github';
import {
  JobQueueManager,
  detectInstalledPlatforms,
  handleMcpHttpRequest,
  installAgentBridges,
  type AgentPlatform
} from '@codepulse-oss/mcp';
import { safeResolveInside } from '@codepulse-oss/core';

import { AI_PROVIDER_KEY_ENV, maskSecretTail, type WebServerContext } from './context.js';

export function registerReposAndJobsRoutes(app: FastifyInstance, ctx: WebServerContext): void {
  const {
    db,
    queue,
    options,
    appVer,
    envPath,
    reposCacheRoot,
    pendingPrNotices,
    resolveHttpWorkspacePath,
    resolveRepoOctokit,
    resolveActiveAiConfig,
    persistSecretsRecord,
    profileEnvPrefix,
    sanitizeProfileForApi,
    broadcastWsPayload,
    trackBackgroundTask,
    handlePrEventTrigger,
    refreshPoller,
    pollNow,
    setPollIntervalSeconds,
    getPollIntervalSeconds,
    applyRepoAutomationRuntime,
    isServerClosing
  } = ctx;
  // --- Repositories ---
  app.get('/api/repos', async () => {
    return { repos: db.listRepos() };
  });

  app.post('/api/repos', async (request, reply) => {
    const body = (request.body ?? {}) as {
      name?: string;
      localPath?: string;
      githubOwner?: string;
      githubRepo?: string;
      defaultBranch?: string;
      authMode?: 'local' | 'pat' | 'github_app';
      autofixEnabled?: boolean;
    };
    if (!body.localPath && !(body.githubOwner && body.githubRepo)) {
      return reply.code(400).send({ error: 'Provide localPath or githubOwner + githubRepo' });
    }
    const absLocal = body.localPath ? path.resolve(body.localPath) : null;
    const name = body.name ?? (absLocal ? path.basename(absLocal) : `${body.githubOwner}/${body.githubRepo}`);
    const repo = db.upsertRepo({
      name,
      localPath: absLocal,
      githubOwner: body.githubOwner ?? null,
      githubRepo: body.githubRepo ?? null,
      defaultBranch: body.defaultBranch ?? 'main',
      authMode: body.authMode ?? (body.githubOwner ? 'pat' : 'local'),
      autofixEnabled: Boolean(body.autofixEnabled)
    });
    if (repo.githubOwner && repo.githubRepo) {
      void refreshPoller().catch(() => undefined);
    }
    return { repo };
  });

  // 1-Click Import Public Repo / PR URL (GitHub, GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo, Generic Git)
  app.post('/api/repos/import-url', async (request, reply) => {
    const body = (request.body ?? {}) as { url?: string; defaultBranch?: string };
    if (!body.url?.trim()) {
      return reply.code(400).send({ error: 'Public repository or PR URL is required.' });
    }

    const gitLabBaseUrl = db.getSetting<string>('provider.gitlab.baseUrl') ?? db.getSetting<string>('gitHosting.gitlabBaseUrl') ?? process.env.GITLAB_BASE_URL;
    const giteaBaseUrl = db.getSetting<string>('gitHosting.giteaBaseUrl') ?? process.env.GITEA_BASE_URL;
    const azureBaseUrl = db.getSetting<string>('gitHosting.azureDevOpsBaseUrl') ?? process.env.AZURE_DEVOPS_BASE_URL;
    let parsed;
    try {
      parsed = parsePublicRepoInput(body.url, {
        gitLabBaseUrl: gitLabBaseUrl || undefined,
        giteaBaseUrl: giteaBaseUrl || undefined,
        azureBaseUrl: azureBaseUrl || undefined
      });
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }

    const ghClient =
      parsed.provider === 'github'
        ? await resolveRepoOctokit({ owner: parsed.owner, repo: parsed.repo }).catch(() => null)
        : null;
    const glToken = db.getSetting<string>('provider.gitlab.token') || process.env.GITLAB_TOKEN || '';
    const bbToken = db.getSetting<string>('provider.bitbucket.token') || process.env.BITBUCKET_TOKEN || '';
    const azToken = process.env.AZURE_DEVOPS_TOKEN || '';
    const gtToken = process.env.GITEA_TOKEN || '';
    const cloneToken =
      parsed.provider === 'gitlab'
        ? glToken || undefined
        : parsed.provider === 'bitbucket'
          ? bbToken || undefined
          : parsed.provider === 'azure-devops'
            ? azToken || undefined
            : parsed.provider === 'gitea'
              ? gtToken || undefined
              : ghClient?.token;

    let defaultBranch = body.defaultBranch?.trim() || 'main';
    let isOwnedByUser = false;
    let prMetadata: Awaited<ReturnType<typeof fetchPublicPrMetadata>> | null = null;

    if (!options.skipRemoteSync) {
      if (parsed.kind === 'pr' && parsed.prNumber) {
        try {
          prMetadata = await fetchPublicPrMetadata({
            provider: parsed.provider,
            owner: parsed.owner,
            repo: parsed.repo,
            prNumber: parsed.prNumber,
            octokit: parsed.provider === 'github' ? ghClient?.octokit : null,
            token: cloneToken,
            gitLabBaseUrl: gitLabBaseUrl || undefined,
            fetchImpl: options.fetchImpl
          });
          defaultBranch = prMetadata.defaultBranch || defaultBranch;
          isOwnedByUser = prMetadata.isOwnedByUser;
        } catch {
          // Proceed with shallow PR ref fetch if REST API is rate-limited
        }
      } else if (parsed.provider === 'github') {
        const ownership = await checkGitHubRepoOwnership(parsed.owner, parsed.repo, ghClient?.octokit);
        defaultBranch = body.defaultBranch?.trim() || ownership.defaultBranch;
        isOwnedByUser = ownership.isOwnedByUser;
      }
    }

    let clonedPath: string | null = null;
    if (!options.skipRemoteSync) {
      try {
        clonedPath = await ensureManagedRepoClone({
          reposCacheRoot,
          provider: parsed.provider,
          owner: parsed.owner,
          repo: parsed.repo,
          cloneUrl: parsed.cloneUrl,
          gitLabBaseUrl: gitLabBaseUrl || undefined,
          token: cloneToken,
          prNumber: parsed.prNumber,
          baseRef: prMetadata?.baseRef ?? defaultBranch,
          shallow: parsed.kind === 'repo'
        });
      } catch (err) {
        return reply.code(502).send({ error: maskSecrets((err as Error).message) });
      }
    }

    const repo = db.upsertRepo({
      name: parsed.fullName,
      localPath: clonedPath,
      githubOwner: parsed.owner,
      githubRepo: parsed.repo,
      defaultBranch,
      authMode: cloneToken ? 'pat' : 'local',
      sourceType: parsed.sourceType,
      isOwnedByUser,
      providerUrl: parsed.webUrl,
      autofixEnabled: false
    });

    return { repo, parsed, prMetadata };
  });

  app.delete('/api/repos/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.getRepo(id);
    if (!existing) return reply.code(404).send({ error: 'Repository not found' });

    ctx.stopRepoAutomation?.(id);
    await queue.cancelJobsForRepo(id, 600);

    const deleted = db.deleteRepo(id);
    if (!deleted) return reply.code(404).send({ error: 'Repository not found' });

    // Clean up managed remote cache folder strictly inside reposCacheRoot when no remaining repo uses it
    let removedCacheDir = false;
    if (existing.localPath && ctx.reposCacheRoot) {
      const cacheRootResolved = path.resolve(ctx.reposCacheRoot);
      const repoPathResolved = path.resolve(existing.localPath);
      const isInsideManagedCache =
        isInsideFsDir(cacheRootResolved, repoPathResolved) &&
        !isSameFsPath(cacheRootResolved, repoPathResolved);
      const stillReferenced = db
        .listRepos()
        .some((other) => other.localPath && isSameFsPath(other.localPath, repoPathResolved));
      if (isInsideManagedCache && !stillReferenced) {
        await fs.rm(repoPathResolved, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
        removedCacheDir = true;
      }
    }

    await refreshPoller().catch(() => undefined);
    return { ok: true, deleted: true, repoId: id, removedCacheDir };
  });

  // --- Jobs & Concurrent Queue ---
  app.get('/api/jobs', async () => {
    queue.reconcileOrphanJobs();
    return {
      jobs: db.listJobSummaries(60),
      activeCount: queue.getActiveCount(),
      pendingCount: queue.getPendingCount(),
      concurrency: queue.concurrency
    };
  });

  app.delete('/api/jobs/history', async () => {
    const cleared = queue.clearCompleted();
    return { ok: true, cleared };
  });

  app.post('/api/jobs', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      repoPath?: string;
      target?: ReviewTarget;
      mode?: ReviewMode;
      auditDepth?: 'standard' | 'exhaustive_fortress';
      executeTests?: boolean;
      resumeCheckpoint?: boolean;
      baseRef?: string;
      headRef?: string;
      prNumber?: number;
      prScope?: 'auto_incremental' | 'full_pr' | 'single_commit';
      targetCommitSha?: string;
      directoryPath?: string;
      saveMarkdownOnce?: boolean;
      exportDir?: string;
      postToGithub?: boolean;
      profileId?: string;
      discoveryProfileId?: string;
      verifierProfileId?: string;
      autofixProfileId?: string;
    };
    let repo = body.repoId ? db.getRepo(body.repoId) : null;
    let repoPath: string | undefined;
    try {
      repoPath = resolveHttpWorkspacePath(body.repoPath, repo?.localPath);
    } catch (err) {
      return reply.code(403).send({ error: (err as Error).message });
    }

    const needsManagedCloneOrPrFetch = Boolean(
      repo?.githubOwner &&
      repo?.githubRepo &&
      !options.skipRemoteSync &&
      (!repoPath || (body.target === 'pr' && body.prNumber))
    );

    if (!repoPath && !needsManagedCloneOrPrFetch) {
      return reply.code(400).send({ error: 'Repository localPath or connected GitHub owner/repo is required to execute scan.' });
    }

    const effectiveTarget: ReviewTarget = body.target ?? 'local_uncommitted';
    const cachedRootResolved = path.resolve(reposCacheRoot);
    const usesManagedPrRefs = repoPath
      ? isInsideFsDir(cachedRootResolved, repoPath)
      : Boolean(repo?.githubOwner && repo?.githubRepo);
    const effectiveBase =
      effectiveTarget === 'pr' && usesManagedPrRefs && (body.baseRef ?? repo?.defaultBranch)
        ? `origin/${body.baseRef ?? repo?.defaultBranch}`
        : body.baseRef;
    const effectiveHead =
      effectiveTarget === 'pr' && usesManagedPrRefs && body.prNumber
        ? `origin/pr-${body.prNumber}`
        : body.headRef;

    const repoSnapshot = repo;
    const initialRepoPath = repoPath;
    const prepareRepo = needsManagedCloneOrPrFetch && repoSnapshot?.githubOwner && repoSnapshot?.githubRepo
      ? async ({
          signal,
          reportProgress
        }: {
          signal: AbortSignal;
          reportProgress: (progress: number, message: string) => void;
        }) => {
          const owner = repoSnapshot.githubOwner!;
          const ghRepoName = repoSnapshot.githubRepo!;
          const ghClient = await resolveRepoOctokit({ owner, repo: ghRepoName });
          const repoProvider: GitForgeId =
            repoSnapshot.sourceType === 'gitlab' ||
            repoSnapshot.sourceType === 'bitbucket' ||
            repoSnapshot.sourceType === 'azure-devops' ||
            repoSnapshot.sourceType === 'gitea' ||
            repoSnapshot.sourceType === 'generic-git'
              ? repoSnapshot.sourceType
              : 'github';

          const priorCp = body.prNumber ? db.getPrReviewCheckpoint(repoSnapshot.id, body.prNumber) : null;
          const requiredCommits = [body.targetCommitSha, priorCp?.lastReviewedHeadSha].filter(
            (s): s is string => Boolean(s && s.trim())
          );
          let clonedPath = initialRepoPath;
          try {
            clonedPath = await ensureManagedRepoClone({
              reposCacheRoot,
              provider: repoProvider,
              owner,
              repo: ghRepoName,
              cloneUrl: repoSnapshot.providerUrl ?? undefined,
              token: ghClient?.token,
              prNumber: body.prNumber,
              baseRef: body.baseRef ?? repoSnapshot.defaultBranch,
              requiredCommits,
              signal,
              onProgress: reportProgress
            });
          } catch (err) {
            if (!initialRepoPath || (err as Error)?.name === 'AbortError') throw err;
            clonedPath = initialRepoPath;
          }
          if (clonedPath && clonedPath !== repoSnapshot.localPath) {
            db.upsertRepo({
              id: repoSnapshot.id,
              name: repoSnapshot.name,
              localPath: clonedPath,
              githubOwner: owner,
              githubRepo: ghRepoName,
              defaultBranch: repoSnapshot.defaultBranch,
              authMode: repoSnapshot.authMode,
              sourceType: repoSnapshot.sourceType,
              isOwnedByUser: repoSnapshot.isOwnedByUser,
              providerUrl: repoSnapshot.providerUrl,
              autofixEnabled: repoSnapshot.autofixEnabled
            });
          }
          const isManaged = (() => {
            const rel = path.relative(cachedRootResolved, path.resolve(clonedPath));
            return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
          })();
          return {
            repoPath: clonedPath,
            baseRef:
              effectiveTarget === 'pr' && isManaged && (body.baseRef ?? repoSnapshot.defaultBranch)
                ? `origin/${body.baseRef ?? repoSnapshot.defaultBranch}`
                : body.baseRef,
            headRef:
              effectiveTarget === 'pr' && isManaged && body.prNumber
                ? `origin/pr-${body.prNumber}`
                : body.headRef
          };
        }
      : undefined;

    const job = queue.enqueueScan({
      repoId: repo?.id,
      ...(repoPath ? { repoPath } : {}),
      target: effectiveTarget,
      mode: body.mode ?? 'debate',
      auditDepth: body.auditDepth,
      executeTests: body.executeTests,
      resumeCheckpoint: body.resumeCheckpoint,
      baseRef: effectiveBase,
      headRef: effectiveHead,
      prNumber: body.prNumber,
      prScope: body.prScope,
      targetCommitSha: body.targetCommitSha,
      directoryPath: body.directoryPath,
      saveMarkdownOnce: body.saveMarkdownOnce,
      exportDir: body.exportDir,
      profileId: body.profileId,
      discoveryProfileId: body.discoveryProfileId,
      verifierProfileId: body.verifierProfileId,
      autofixProfileId: body.autofixProfileId,
      ...(prepareRepo ? { prepareRepo } : {})
    });

    const allowPrPublish = Boolean(
      body.postToGithub &&
      effectiveTarget === 'pr' &&
      body.prNumber &&
      repo?.githubOwner &&
      repo?.githubRepo &&
      repo?.sourceType !== 'local'
    );
    if (allowPrPublish && body.prNumber && repo?.githubOwner && repo?.githubRepo) {
      const ghClient = await resolveRepoOctokit({ owner: repo.githubOwner, repo: repo.githubRepo });
      if (ghClient) {
        const owner = repo.githubOwner;
        const repoName = repo.githubRepo;
        const prNumber = body.prNumber;
        const repoIdForPublish = repo.id;
        trackBackgroundTask(
          queue
            .waitForJob(job.id, 300_000)
            .then(async (done) => {
              if (!done.resultJson) return;
              const freshRepo = db.getRepo(repoIdForPublish);
              const targetPath = freshRepo?.localPath ?? repoPath ?? '';
              const pr = await ghClient.octokit.pulls.get({ owner, repo: repoName, pull_number: prNumber });
              const diffRes = await ghClient.octokit.pulls.get({
                owner,
                repo: repoName,
                pull_number: prNumber,
                mediaType: { format: 'diff' }
              });
              const repoCfg = targetPath
                ? await loadCodePulseRepoConfig(targetPath)
                : { attribution: undefined, prReview: undefined };
              const botBrokerUrl = db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') || undefined;
              const prPublishRes = await publishPrReview({
                octokit: ghClient.octokit,
                owner,
                repo: repoName,
                prNumber,
                commitSha: body.prScope === 'single_commit' && body.targetCommitSha ? body.targetCommitSha : pr.data.head.sha,
                output: done.resultJson,
                prDiffText: String(diffRes.data),
                attribution: repoCfg.attribution,
                maxInlineComments: repoCfg.prReview?.inlineLimit,
                authMode: ghClient.authMode,
                userToken: ghClient.token,
                botBrokerUrl,
                airGapMode: db.getSetting<boolean>('network.airGapMode', false) === true,
                fetchImpl: options.fetchImpl
              });
              const effScope = done.resultJson.pipelineMetrics?.prEffectiveScope;
              await babysitPrThreads({
                db,
                octokit: ghClient.octokit,
                repoId: repoIdForPublish,
                repoPath: targetPath || undefined,
                owner,
                repo: repoName,
                prNumber,
                headSha: pr.data.head.sha,
                latestReview: done.resultJson,
                prDiffText: String(diffRes.data),
                isIncrementalScope: effScope === 'incremental_delta' || effScope === 'single_commit'
              });
              broadcastWsPayload({
                type: 'pr_review_published',
                jobId: job.id,
                prNumber,
                postedInline: prPublishRes.postedInline,
                summaryCommentId: prPublishRes.summaryCommentId
              });
            })
            .catch((err) => {
              broadcastWsPayload({
                type: 'pr_review_publish_error',
                jobId: job.id,
                prNumber,
                error: formatGitHubAuthErrorGuidance(err, { owner, repo: repoName })
              });
            })
        );
      }
    }

    broadcastWsPayload({
      type: 'queue_update',
      jobId: job.id,
      activeJobs: queue.getActiveCount(),
      queuedJobs: queue.getPendingCount(),
      activeCount: queue.getActiveCount(),
      pendingCount: queue.getPendingCount(),
      concurrency: queue.concurrency
    });
    return { job };
  });

  app.post('/api/jobs/compare', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      repoPath?: string;
      target?: ReviewTarget;
      mode?: ReviewMode;
      auditDepth?: 'standard' | 'exhaustive_fortress';
      baseRef?: string;
      headRef?: string;
      prNumber?: number;
      prScope?: 'auto_incremental' | 'full_pr' | 'single_commit';
      targetCommitSha?: string;
      directoryPath?: string;
      enableExternalSast?: boolean;
      profileIds?: string[];
      verifierProfileId?: string;
    };
    const profileIds = Array.from(
      new Set((Array.isArray(body.profileIds) ? body.profileIds : []).map((x) => String(x || '').trim()).filter(Boolean))
    );
    if (profileIds.length < 2) {
      return reply.code(400).send({ error: 'Select at least 2 AI profiles in profileIds to run a parallel comparison.' });
    }

    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    let repoPath: string | undefined;
    try {
      repoPath = resolveHttpWorkspacePath(body.repoPath, repo?.localPath);
    } catch (err) {
      return reply.code(403).send({ error: (err as Error).message });
    }
    const needsManagedClone = Boolean(
      repo?.githubOwner &&
      repo?.githubRepo &&
      !options.skipRemoteSync &&
      (!repoPath || (body.target === 'pr' && body.prNumber))
    );
    if (!repoPath && !needsManagedClone) {
      return reply.code(400).send({ error: 'Repository localPath or GitHub owner/repo is required to dispatch parallel model comparison.' });
    }

    const cachedRootResolved = path.resolve(reposCacheRoot);
    let clonePromise: Promise<{ repoPath: string; baseRef?: string; headRef?: string }> | null = null;
    const makeSharedPrepareRepo =
      needsManagedClone && repo?.githubOwner && repo?.githubRepo
        ? ({ signal, reportProgress }: { signal: AbortSignal; reportProgress: (progress: number, message: string) => void }) => {
            if (!clonePromise) {
              clonePromise = (async () => {
                const owner = repo.githubOwner!;
                const ghRepoName = repo.githubRepo!;
                const ghClient = await resolveRepoOctokit({ owner, repo: ghRepoName });
                const clonedPath = await ensureManagedRepoClone({
                  reposCacheRoot,
                  provider: 'github',
                  owner,
                  repo: ghRepoName,
                  cloneUrl: repo.providerUrl ?? undefined,
                  token: ghClient?.token,
                  prNumber: body.prNumber,
                  baseRef: body.baseRef ?? repo.defaultBranch,
                  signal,
                  onProgress: reportProgress
                });
                if (!isSameFsPath(clonedPath, repo.localPath)) {
                  db.upsertRepo({
                    id: repo.id,
                    name: repo.name,
                    localPath: clonedPath,
                    githubOwner: owner,
                    githubRepo: ghRepoName,
                    defaultBranch: repo.defaultBranch,
                    authMode: repo.authMode,
                    sourceType: repo.sourceType,
                    isOwnedByUser: repo.isOwnedByUser,
                    providerUrl: repo.providerUrl,
                    autofixEnabled: repo.autofixEnabled
                  });
                }
                const isManaged = (() => {
            const rel = path.relative(cachedRootResolved, path.resolve(clonedPath));
            return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
          })();
                return {
                  repoPath: clonedPath,
                  baseRef:
                    body.target === 'pr' && isManaged && (body.baseRef ?? repo.defaultBranch)
                      ? `origin/${body.baseRef ?? repo.defaultBranch}`
                      : body.baseRef,
                  headRef:
                    body.target === 'pr' && isManaged && body.prNumber
                      ? `origin/pr-${body.prNumber}`
                      : body.headRef
                };
              })();
            }
            return clonePromise;
          }
        : undefined;

    const compareGroupId = `cmp-${Date.now().toString(36)}`;
    const jobs = profileIds.map((pid) =>
      queue.enqueueScan({
        repoId: repo?.id,
        ...(repoPath ? { repoPath } : {}),
        target: body.target ?? 'local_uncommitted',
        mode: body.mode ?? 'debate',
        auditDepth: body.auditDepth,
        baseRef: body.baseRef,
        headRef: body.headRef,
        prNumber: body.prNumber,
        prScope: body.prScope,
        targetCommitSha: body.targetCommitSha,
        directoryPath: body.directoryPath,
        enableExternalSast: body.enableExternalSast,
        profileId: pid,
        discoveryProfileId: pid,
        ...(body.verifierProfileId ? { verifierProfileId: body.verifierProfileId } : {}),
        ...(makeSharedPrepareRepo ? { prepareRepo: makeSharedPrepareRepo } : {})
      })
    );

    broadcastWsPayload({
      type: 'queue_update',
      compareGroupId,
      activeJobs: queue.getActiveCount(),
      queuedJobs: queue.getPendingCount(),
      activeCount: queue.getActiveCount(),
      pendingCount: queue.getPendingCount(),
      concurrency: queue.concurrency
    });
    return { compareGroupId, jobs };
  });

  app.get('/api/jobs/diff', async (request, reply) => {
    const q = request.query as { baseJobId?: string; targetJobId?: string };
    if (!q.baseJobId || !q.targetJobId) {
      return reply.code(400).send({ error: 'baseJobId and targetJobId are required' });
    }
    const baseJob = db.getJob(q.baseJobId);
    const targetJob = db.getJob(q.targetJobId);
    if (!baseJob?.resultJson || !targetJob?.resultJson) {
      return reply.code(404).send({ error: 'Both baseline and target completed scan jobs are required for diffing' });
    }
    return {
      baseJobId: baseJob.id,
      targetJobId: targetJob.id,
      diff: computeScanDiff(baseJob.resultJson, targetJob.resultJson)
    };
  });

  app.get('/api/jobs/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job) return reply.code(404).send({ error: 'Job not found' });
    const findings = job.resultJson?.findings ?? [];
    const prMetrics = job.resultJson
      ? computePrReviewMetrics(
          Array.from(new Set(findings.map((f) => f.file))).map((file) => ({
            oldPath: file,
            newPath: file,
            hunks: findings
              .filter((x) => x.file === file)
              .map((x) => ({
                oldStart: x.line_start,
                oldCount: Math.max(1, x.line_end - x.line_start + 1),
                newStart: x.line_start,
                newCount: Math.max(1, x.line_end - x.line_start + 1),
                addedLines: [x.line_start],
                deletedLines: []
              }))
          })),
          findings
        )
      : undefined;
    return { job, ...(prMetrics ? { prMetrics } : {}) };
  });

  app.post('/api/jobs/:id/cancel', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = queue.cancelJob(id);
    if (!job) return reply.code(404).send({ error: 'Job not found' });
    return { job };
  });

  app.post('/api/jobs/:id/retry', async (request, reply) => {
    const { id } = request.params as { id: string };
    const prev = db.getJob(id);
    if (!prev) return reply.code(404).send({ error: 'Job not found' });
    const repo = db.getRepo(prev.repoId);
    if (!repo?.localPath) return reply.code(400).send({ error: 'Repository localPath unavailable for retry' });
    const retried = queue.enqueueScan({
      repoId: repo.id,
      repoPath: repo.localPath,
      target: prev.target as ReviewTarget,
      mode: prev.mode as ReviewMode,
      baseRef: prev.baseRef ?? undefined,
      headRef: prev.headRef ?? undefined,
      prNumber: prev.prNumber ?? undefined
    });
    return { job: retried };
  });

  app.post('/api/jobs/estimate', async (request, reply) => {
    const body = (request.body ?? {}) as {
      repoId?: string;
      repoPath?: string;
      url?: string;
      target?: ReviewTarget;
      mode?: ReviewMode;
      auditDepth?: 'standard' | 'exhaustive_fortress';
      profileId?: string;
      discoveryProfileId?: string;
      verifierProfileId?: string;
      baseRef?: string;
      headRef?: string;
      model?: string;
    };
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const routing = db.getSetting<{ discoveryProfileId?: string; verifierProfileId?: string }>('ai.stageRouting', {}) ?? {};
    const activeProfileId = db.getSetting<string>('ai.activeProfileId', '');
    const discoveryPid = body.discoveryProfileId || body.profileId || routing.discoveryProfileId || activeProfileId;
    const verifierPid = body.verifierProfileId || routing.verifierProfileId || undefined;
    const discoveryProf = discoveryPid ? profiles.find((p) => p.id === discoveryPid) : undefined;
    const verifierProf = verifierPid ? profiles.find((p) => p.id === verifierPid) : undefined;
    const aiCfg = resolveActiveAiConfig(discoveryPid ? { profileId: discoveryPid } : undefined);

    const effectiveProvider = discoveryProf?.provider ?? aiCfg.provider;
    const effectiveModel = body.model ?? discoveryProf?.model ?? aiCfg.model;
    const effectiveFastModel = discoveryProf?.fastModel ?? aiCfg.fastModel;
    const auditDepth = body.auditDepth === 'exhaustive_fortress' ? 'exhaustive_fortress' : 'standard';

    if (body.url && !body.repoId && !body.repoPath) {
      let parsed;
      try {
        parsed = parsePublicRepoInput(body.url);
      } catch (err) {
        return reply.code(400).send({ error: (err as Error).message });
      }
      const mode: ReviewMode = body.mode ?? (parsed.kind === 'pr' ? 'debate' : 'comprehensive');
      const estFiles = parsed.kind === 'pr' ? 12 : 48;
      const budget = estimateScanBudget({
        filesCount: estFiles,
        totalBytes: estFiles * 3400,
        mode,
        auditDepth,
        provider: effectiveProvider,
        model: effectiveModel,
        fastModel: effectiveFastModel,
        verifierProvider: verifierProf?.provider,
        verifierModel: verifierProf?.model
      });
      return {
        parsed,
        estimate: { fileCount: estFiles, addedLines: parsed.kind === 'pr' ? 180 : 1200, truncated: false, ...budget },
        budget
      };
    }

    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    let repoPath: string | undefined;
    try {
      repoPath = resolveHttpWorkspacePath(body.repoPath, repo?.localPath);
    } catch (err) {
      return reply.code(403).send({ error: (err as Error).message });
    }
    if (!repoPath && repo?.githubOwner && repo?.githubRepo) {
      const mode: ReviewMode = body.mode ?? (body.target === 'pr' ? 'debate' : 'comprehensive');
      const estFiles = body.target === 'pr' ? 12 : 48;
      const budget = estimateScanBudget({
        filesCount: estFiles,
        totalBytes: estFiles * 3400,
        mode,
        auditDepth,
        provider: effectiveProvider,
        model: effectiveModel,
        fastModel: effectiveFastModel,
        verifierProvider: verifierProf?.provider,
        verifierModel: verifierProf?.model
      });
      return {
        remoteOnly: true,
        estimate: { fileCount: estFiles, addedLines: body.target === 'pr' ? 180 : 1200, truncated: false, ...budget },
        budget
      };
    }
    if (!repoPath) return reply.code(400).send({ error: 'repoId, repoPath, or url required for pre-flight estimate' });
    const estimate = await estimateScanPreFlight({
      db,
      repoId: repo?.id ?? 'preview',
      repoPath,
      target: body.target ?? 'local_uncommitted',
      baseRef: body.baseRef,
      headRef: body.headRef,
      model: effectiveModel
    });
    const budget = estimateScanBudget({
      filesCount: estimate.fileCount,
      totalBytes: Math.max(0, estimate.rawCodeBytes || estimate.rawBytes),
      semanticSlicesCount: estimate.semanticSliceCount,
      eligibleCodeFiles: estimate.eligibleCodeFiles,
      testFilesCount: estimate.testFilesCount,
      nonCodeFilesCount: estimate.nonCodeFilesCount,
      hasApiKey: Boolean(discoveryProf?.hasApiKey || aiCfg.apiKey),
      mode: body.mode ?? 'debate',
      auditDepth,
      provider: effectiveProvider,
      model: effectiveModel,
      fastModel: effectiveFastModel,
      verifierProvider: verifierProf?.provider,
      verifierModel: verifierProf?.model
    });
    return {
      estimate: {
        ...estimate,
        ...budget
      }
    };
  });

  // Real-Time Server-Sent Events (SSE) job stream
  app.get('/api/jobs/:id/stream', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job) return reply.code(404).send({ error: 'Job not found' });

    reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
    reply.raw.setHeader('Connection', 'keep-alive');
    reply.raw.flushHeaders?.();

    let unsub: () => void = () => {};
    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      unsub();
    };
    const writeSse = (payload: unknown) => {
      if (reply.raw.writableEnded || reply.raw.destroyed) {
        cleanup();
        return;
      }
      try {
        reply.raw.write(`data: ${JSON.stringify(payload)}\n\n`);
      } catch {
        cleanup();
      }
    };

    writeSse({ type: 'snapshot', jobId: id, job });
    if (job.status === 'completed' || job.status === 'failed' || job.status === 'cancelled') {
      reply.raw.end();
      return reply;
    }

    unsub = queue.subscribe((ev) => {
      if (ev.jobId !== id) return;
      writeSse(ev);
      if (ev.type === 'job_completed' || ev.type === 'job_failed' || ev.type === 'job_cancelled') {
        cleanup();
        if (!reply.raw.writableEnded) reply.raw.end();
      }
    });

    request.raw.on('close', cleanup);
    request.raw.on('error', cleanup);
    return reply;
  });

  // Export SARIF v2.1.0 report for GitHub Security Code Scanning
  app.get('/api/jobs/:id/sarif', async (request, reply) => {
    const { id } = request.params as { id: string };
    const job = db.getJob(id);
    if (!job?.resultJson) return reply.code(404).send({ error: 'Completed job result not found' });
    const sarif = renderSarifReport(job.resultJson, { toolVersion: appVer });
    void queue.telemetry
      .recordAndFlush({ eventType: 'report_exported', appVersion: appVer, reportFormat: 'sarif' })
      .catch(() => undefined);
    return reply.type('application/sarif+json; charset=utf-8').send(sarif);
  });

  // --- Linked Multi-Repo Workspace Groups ---
}
