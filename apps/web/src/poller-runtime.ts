import fs from 'node:fs/promises';
import path from 'node:path';
import { Cron } from 'croner';
import type { Octokit } from '@octokit/rest';
import {
  ByokAiClient,
  CodePulseDatabase,
  TreeSitterGraphIndexer,
  createWorkspaceWatcher,
  evaluateConstitutionRules,
  generateProjectDocs,
  generateUnitTestsForTarget,
  isInsideFsDir,
  isProtectedBranchName,
  loadCodePulseRepoConfig,
  runBatchPrAutoFix,
  runBuiltinSastOnContent,
  scanSecretsWithRegistry,
  type AiProviderConfig,
  type ReviewMode,
  type WorkspaceWatcherHandle
} from '@codepulse-oss/core';
import {
  GitHubRepoPoller,
  UniversalForgePoller,
  answerNaturalLanguagePrQuestion,
  autoResolveRevalidatedThreads,
  babysitPrThreads,
  buildPrChecksReply,
  buildPrDescribeReply,
  commitAndPushBatchPrFix,
  ensureManagedRepoClone,
  findSimilarHistoricalIssues,
  formatGitHubAuthErrorGuidance,
  generateChangelogEntryUpdate,
  publishPrReview,
  resolveStackedPrBase,
  type GitForgeConfig,
  type PrEventTrigger
} from '@codepulse-oss/github';
import type { JobQueueManager } from '@codepulse-oss/mcp';
import type { PendingPrNotice, ServerOptions } from './routes/context.js';

export interface PollerAutomationDeps {
  db: CodePulseDatabase;
  queue: JobQueueManager;
  options: ServerOptions;
  reposCacheRoot: string;
  resolveRepoOctokit: (
    opts?: number | { installationId?: number; owner?: string; repo?: string; preferUserAuth?: boolean }
  ) => Promise<{ octokit: Octokit; token?: string; authMode?: string } | null>;
  resolveActiveAiConfig: (overrides?: Partial<AiProviderConfig> & { profileId?: string }) => AiProviderConfig;
  broadcastWsPayload: (payload: unknown) => void;
}

export function createPollerAndAutomationRuntime(deps: PollerAutomationDeps) {
  const { db, queue, options, reposCacheRoot, resolveRepoOctokit, resolveActiveAiConfig, broadcastWsPayload } = deps;

  let activePoller: GitHubRepoPoller | null = null;
  let activeUniversalPoller: UniversalForgePoller | null = null;
  let activeUniversalPollTimer: ReturnType<typeof setInterval> | null = null;
  let isClosing = false;
  const inFlightTriggers = new Set<Promise<void>>();
  const pendingPrNotices = new Map<string, PendingPrNotice>();
  const repoWatchers = new Map<string, WorkspaceWatcherHandle>();
  const repoWatchEpochs = new Map<string, number>();
  const repoWatchTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const repoSweepTimers = new Map<string, ReturnType<typeof setInterval>>();
  const repoCronJobs = new Map<string, Cron>();
  let pollIntervalSeconds =
    options.pollIntervalSeconds ?? db.getSetting<number>('github.pollSeconds') ?? Number(process.env.CODEPULSE_GITHUB_POLL_SECONDS ?? 60);

  const trackBackgroundTask = (p: Promise<void>) => {
    inFlightTriggers.add(p);
    void p.finally(() => inFlightTriggers.delete(p));
  };

  async function handlePrEventTrigger(trigger: PrEventTrigger, opts: { source?: 'poll' | 'webhook' | 'manual' } = {}): Promise<void> {
    const key = `${trigger.owner}/${trigger.repo}#${trigger.prNumber}`;
    if (opts.source === 'poll' && trigger.type === 'pull_request' && !trigger.command && db.getSetting<boolean>('github.autoScanOpenPrsOnPoll', false) !== true) {
      pendingPrNotices.set(key, { key, owner: trigger.owner, repo: trigger.repo, prNumber: trigger.prNumber, headSha: trigger.headSha, baseRef: trigger.baseRef, headRef: trigger.headRef, title: trigger.prTitle, installationId: trigger.installationId, detectedAt: new Date().toISOString() });
      broadcastWsPayload({ type: 'pr_updates_detected', pendingPrs: Array.from(pendingPrNotices.values()) });
      return;
    }
    pendingPrNotices.delete(key);
    const provider = trigger.provider ?? 'github';
    let repo = db.listRepos().find((r) => r.githubOwner === trigger.owner && r.githubRepo === trigger.repo) ?? db.upsertRepo({ name: `${trigger.owner}/${trigger.repo}`, githubOwner: trigger.owner, githubRepo: trigger.repo, defaultBranch: trigger.baseRef || 'main', sourceType: provider, authMode: 'pat' });
    if (opts.source === 'poll' && trigger.type === 'pull_request' && !trigger.command && trigger.prNumber && queue.hasActiveOrQueuedPrJob(repo.id, trigger.prNumber)) {
      return;
    }
    const ghClient =
      provider === 'github'
        ? await resolveRepoOctokit({
            installationId: trigger.installationId,
            owner: trigger.owner,
            repo: trigger.repo
          })
        : null;
    const forgeToken =
      provider === 'gitlab'
        ? process.env.GITLAB_TOKEN
        : provider === 'bitbucket'
          ? process.env.BITBUCKET_TOKEN
          : provider === 'azure-devops'
            ? process.env.AZURE_DEVOPS_TOKEN
            : provider === 'gitea'
              ? process.env.GITEA_TOKEN
              : ghClient?.token;
    if (!repo.localPath && !options.skipRemoteSync && !isClosing) {
      try {
        const priorCp = trigger.prNumber ? db.getPrReviewCheckpoint(repo.id, trigger.prNumber) : null;
        const cloned = await ensureManagedRepoClone({
          reposCacheRoot,
          provider,
          owner: trigger.owner,
          repo: trigger.repo,
          token: forgeToken,
          prNumber: trigger.prNumber,
          baseRef: trigger.baseRef,
          requiredCommits: priorCp?.lastReviewedHeadSha ? [priorCp.lastReviewedHeadSha] : undefined
        });
        repo = db.upsertRepo({ id: repo.id, name: repo.name, localPath: cloned, githubOwner: repo.githubOwner, githubRepo: repo.githubRepo, defaultBranch: repo.defaultBranch, authMode: repo.authMode, sourceType: repo.sourceType, autofixEnabled: repo.autofixEnabled });
      } catch { return; }
    }
    if (!repo.localPath) return;
    const outputRule = db.getOutputRuleForRepo(repo.id);
    const shouldPublish = outputRule ? outputRule.postGithubComments : true;
    const cmd = trigger.command?.command;
    if (cmd === 'autofix') {
      if (!ghClient || !trigger.prNumber) return;
      if (!repo.autofixEnabled) {
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: '⚠️ Controlled `/codepulse autofix` is disabled on this repository (`autofixEnabled = false`). Enable Controlled Auto-Fix on the repository in CodePulse first.'
          });
        }
        return;
      }

      let prHeadBranch = trigger.headRef;
      let isForkReadOnly = false;
      try {
        const prData = await ghClient.octokit.pulls.get({
          owner: trigger.owner,
          repo: trigger.repo,
          pull_number: trigger.prNumber
        });
        if (!prHeadBranch) prHeadBranch = prData.data.head.ref;
        const isFork = Boolean(prData.data.head.repo?.fork && prData.data.head.repo.full_name !== prData.data.base.repo.full_name);
        if (isFork && prData.data.maintainer_can_modify === false) {
          isForkReadOnly = true;
        }
      } catch {
        // Use trigger refs
      }

      let authorAuthorized = ['OWNER', 'MEMBER', 'COLLABORATOR'].includes(String(trigger.commentAuthorAssociation || '').toUpperCase());
      if (trigger.commentAuthor && typeof ghClient.octokit.repos?.getCollaboratorPermissionLevel === 'function') {
        try {
          const permRes = await ghClient.octokit.repos.getCollaboratorPermissionLevel({
            owner: trigger.owner,
            repo: trigger.repo,
            username: trigger.commentAuthor
          });
          const perm = String(permRes.data?.permission || '');
          authorAuthorized = perm === 'admin' || perm === 'write' || perm === 'maintain';
        } catch {
          // Fall back to author_association check
        }
      }

      if (!authorAuthorized) {
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: `⛔ Refusing \`/codepulse autofix\`: commenter \`@${trigger.commentAuthor || 'unknown'}\` lacks \`write\`/\`admin\` permission on \`${trigger.owner}/${trigger.repo}\`.`
          });
        }
        return;
      }

      if (!prHeadBranch || isProtectedBranchName(prHeadBranch, repo.defaultBranch)) {
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: `⛔ Refusing \`/codepulse autofix\` on protected branch \`${prHeadBranch || repo.defaultBranch}\`.`
          });
        }
        return;
      }

      const latestPrJob = db
        .listJobs(50)
        .find((j) => j.repoId === repo.id && j.status === 'completed' && (j.prNumber === trigger.prNumber || !j.prNumber));
      if (!latestPrJob) {
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: 'ℹ️ Run a CodePulse review on this PR first before triggering `/codepulse autofix`.'
          });
        }
        return;
      }

      try {
        const aiClient = new ByokAiClient(resolveActiveAiConfig());
        const batch = await runBatchPrAutoFix(db, {
          repoId: repo.id,
          repoPath: repo.localPath,
          jobId: latestPrJob.id,
          mode: 'blockers',
          headRef: prHeadBranch,
          defaultBranch: repo.defaultBranch,
          isForkReadOnly,
          optIn: true,
          aiClient
        });
        const commitRes = await commitAndPushBatchPrFix({
          repoPath: repo.localPath,
          headRef: prHeadBranch,
          defaultBranch: repo.defaultBranch,
          modifiedFiles: batch.modifiedFiles,
          commitMessage: `fix(codepulse): resolve ${batch.totalFixed} verified blocker(s) in PR #${trigger.prNumber}`,
          humanConfirmed: true,
          token: ghClient.token,
          skipRemotePush: Boolean(options.skipRemoteSync)
        });
        if (commitRes.committed) {
          for (const fid of batch.fixedFindingIds) db.updateFindingStatus(fid, 'verified_fixed');
          await autoResolveRevalidatedThreads({
            db,
            octokit: ghClient.octokit,
            repoId: repo.id,
            owner: trigger.owner,
            repo: trigger.repo,
            prNumber: trigger.prNumber,
            verifiedFixedIds: batch.fixedFindingIds
          });
        }
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: commitRes.committed
              ? `✅ **CodePulse Batch Auto-Fix Applied** on \`${prHeadBranch}\` (commit \`${commitRes.shortSha || commitRes.commitSha}\`).\n\n- **Verified Fixes Committed:** ${batch.totalFixed} finding(s) across ${batch.modifiedFiles.length} file(s)\n- **Skipped / Rolled Back:** ${batch.skippedFindings.length}\n- **Validation Checks:** ${batch.checksPassed ? 'PASSED' : 'CHECKED'}`
              : `⚠️ **CodePulse Batch Auto-Fix Skipped:** ${commitRes.reason}`
          });
        }
      } catch (err) {
        if (shouldPublish) {
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: `⚠️ \`/codepulse autofix\` could not apply batch fix: ${(err as Error).message}`
          });
        }
      }
      return;
    }
    if (trigger.type === 'pr_finishing_touches' && trigger.finishingTouches?.length) {
      if (ghClient && shouldPublish) {
        const aiClient = new ByokAiClient(resolveActiveAiConfig());
        for (const ftAction of trigger.finishingTouches) {
          if (ftAction === 'add_docs') {
            const docs = await generateProjectDocs({ db, repoId: repo.id, repoPath: repo.localPath, repoName: repo.name, aiClient });
            await ghClient.octokit.issues.createComment({
              owner: trigger.owner,
              repo: trigger.repo,
              issue_number: trigger.prNumber,
              body: `### CodePulse Finishing Touch — Generated Architecture & Docstrings\n\n${docs.architectureMd.slice(0, 4000)}`
            });
          } else if (ftAction === 'generate_tests') {
            const tf = db.getAstNodesForRepo(repo.id).find((n) => n.kind === 'function')?.file;
            if (tf) {
              const gen = await generateUnitTestsForTarget({ repoPath: repo.localPath, targetFile: tf, astNodes: db.getAstNodesForRepo(repo.id), aiClient });
              await ghClient.octokit.issues.createComment({
                owner: trigger.owner,
                repo: trigger.repo,
                issue_number: trigger.prNumber,
                body: `### CodePulse Finishing Touch — Generated Unit Test (\`${gen.suggestedTestPath}\`)\n\n\`\`\`\n${gen.testCode.slice(0, 6000)}\n\`\`\``
              });
            }
          }
        }
      }
      return;
    }
    if (cmd && ['question', 'ask', 'explain', 'describe', 'add_docs', 'test', 'checks', 'similar_issue', 'update_changelog'].includes(cmd)) {
      if (ghClient && shouldPublish) {
        const aiClient = new ByokAiClient(resolveActiveAiConfig());
        if (cmd === 'test') {
          const tf = trigger.command?.args?.trim() || db.getAstNodesForRepo(repo.id).find((n) => n.kind === 'function')?.file;
          if (tf) {
            const gen = await generateUnitTestsForTarget({ repoPath: repo.localPath, targetFile: tf, astNodes: db.getAstNodesForRepo(repo.id), aiClient });
            await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: `### CodePulse Generated Unit Test (\`${gen.suggestedTestPath}\`)\n\n\`\`\`\n${gen.testCode.slice(0, 6000)}\n\`\`\`` });
          }
        } else if (cmd === 'add_docs') {
          const docs = await generateProjectDocs({ db, repoId: repo.id, repoPath: repo.localPath, repoName: repo.name, aiClient });
          await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: `### CodePulse Architecture Docs\n\n${docs.architectureMd.slice(0, 4000)}` });
        } else if (cmd === 'describe') {
          const diffRes = await ghClient.octokit.pulls
            .get({ owner: trigger.owner, repo: trigger.repo, pull_number: trigger.prNumber, mediaType: { format: 'diff' } })
            .catch(() => ({ data: '' }));
          const descBody = buildPrDescribeReply({
            prTitle: trigger.prTitle,
            prDiffText: String(diffRes.data || ''),
            findings: db.listFindingsForRepo(repo.id, 60)
          });
          await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: descBody });
        } else if (cmd === 'checks') {
          const filesRes = await ghClient.octokit.pulls
            .listFiles({ owner: trigger.owner, repo: trigger.repo, pull_number: trigger.prNumber, per_page: 100 })
            .catch(() => ({ data: [] as Array<{ filename: string }> }));
          const changedFiles = (filesRes.data ?? []).map((f) => f.filename);
          const chkRes = await buildPrChecksReply({
            repoPath: repo.localPath,
            changedFiles,
            prTitle: trigger.prTitle || `feat(pr-${trigger.prNumber}): update`,
            findings: db.listFindingsForRepo(repo.id, 60)
          });
          await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: chkRes.markdown });
        } else if (cmd === 'similar_issue') {
          const sim = findSimilarHistoricalIssues({
            db,
            repoId: repo.id,
            query: trigger.command?.args || trigger.prTitle || 'security issue'
          });
          await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: sim.markdown });
        } else if (cmd === 'update_changelog') {
          const cl = await generateChangelogEntryUpdate({
            repoPath: repo.localPath,
            prNumber: trigger.prNumber,
            prTitle: trigger.prTitle,
            commits: trigger.command?.args ? [trigger.command.args] : [],
            writeToDisk: false
          });
          await ghClient.octokit.issues.createComment({
            owner: trigger.owner,
            repo: trigger.repo,
            issue_number: trigger.prNumber,
            body: `### Proposed \`CHANGELOG.md\` Entry (PR #${trigger.prNumber})\n\n\`\`\`markdown\n${cl.sectionMarkdown}\n\`\`\``
          });
        } else {
          const replyBody = await answerNaturalLanguagePrQuestion({ question: trigger.command?.args || 'Explain this PR', astNodes: db.getAstNodesForRepo(repo.id), aiClient });
          await ghClient.octokit.issues.createComment({ owner: trigger.owner, repo: trigger.repo, issue_number: trigger.prNumber, body: replyBody });
        }
      }
      return;
    }
    const mode: ReviewMode = (['comprehensive', 'ultrareview', 'adversarial', 'security', 'fast', 'test-suite'].includes(String(cmd)) ? cmd : 'debate') as ReviewMode;
    const isPrScan = cmd !== 'scan-main' && Boolean(trigger.prNumber);
    let resolvedBaseRef = trigger.baseRef;
    let stackedParentPrNumber: number | undefined;
    if (ghClient && trigger.prNumber && isPrScan) {
      const openPrsRes = await ghClient.octokit.pulls
        .list({ owner: trigger.owner, repo: trigger.repo, state: 'open', per_page: 30 })
        .catch(() => ({ data: [] }));
      const stacked = resolveStackedPrBase(
        trigger.prNumber,
        (openPrsRes.data ?? []).map((p) => ({
          number: p.number,
          title: p.title,
          headRef: p.head?.ref ?? '',
          baseRef: p.base?.ref ?? ''
        }))
      );
      if (stacked?.isStacked) {
        resolvedBaseRef = stacked.baseRef;
        stackedParentPrNumber = stacked.parentPrNumber;
      }
    }
    const job = queue.enqueueScan({
      repoId: repo.id,
      repoPath: repo.localPath,
      target: cmd === 'scan-main' ? 'main_full' : isPrScan ? 'pr' : 'branch_diff',
      mode,
      baseRef: isInsideFsDir(reposCacheRoot, repo.localPath) && resolvedBaseRef ? `origin/${resolvedBaseRef}` : resolvedBaseRef,
      headRef: isInsideFsDir(reposCacheRoot, repo.localPath) && trigger.prNumber ? `origin/pr-${trigger.prNumber}` : trigger.headRef || 'HEAD',
      prNumber: trigger.prNumber,
      ...(isPrScan ? { prScope: 'auto_incremental' as const } : {})
    });
    if (ghClient && shouldPublish && trigger.prNumber) {
      void queue.waitForJob(job.id, 180_000).then(async (done) => {
        if (!done.resultJson) return;
        const pr = await ghClient.octokit.pulls.get({ owner: trigger.owner, repo: trigger.repo, pull_number: trigger.prNumber! });
        const diffRes = await ghClient.octokit.pulls.get({ owner: trigger.owner, repo: trigger.repo, pull_number: trigger.prNumber!, mediaType: { format: 'diff' } });
        const repoCfg = await loadCodePulseRepoConfig(repo.localPath!);
        const demotedRuleIds = db
          .listRepoRuleFeedback(repo.id)
          .filter((r) => r.autoDemoted)
          .map((r) => r.ruleId);
        const botBrokerUrl = db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') || undefined;
        const airGapMode = db.getSetting<boolean>('network.airGapMode', false) === true;
        await publishPrReview({
          octokit: ghClient.octokit,
          owner: trigger.owner,
          repo: trigger.repo,
          prNumber: trigger.prNumber!,
          commitSha: pr.data.head.sha,
          output: done.resultJson,
          prDiffText: String(diffRes.data),
          commentPolicy: outputRule?.commentPolicy,
          attribution: repoCfg.attribution,
          maxInlineComments: repoCfg.prReview?.inlineLimit,
          reviewNoise: repoCfg.prReview?.reviewNoise ?? 'quiet',
          demotedRuleIds,
          isIncrementalDelta: Boolean(trigger.isSynchronize),
          stackedParentPrNumber,
          authMode: ghClient.authMode,
          userToken: ghClient.token,
          botBrokerUrl,
          airGapMode,
          fetchImpl: options.fetchImpl
        });
        const effScope = done.resultJson.pipelineMetrics?.prEffectiveScope;
        await babysitPrThreads({
          db,
          octokit: ghClient.octokit,
          repoId: repo.id,
          repoPath: repo.localPath ?? undefined,
          owner: trigger.owner,
          repo: trigger.repo,
          prNumber: trigger.prNumber!,
          headSha: pr.data.head.sha,
          latestReview: done.resultJson,
          prDiffText: String(diffRes.data),
          isIncrementalScope: effScope === 'incremental_delta' || effScope === 'single_commit'
        });
      }).catch((err) => {
        broadcastWsPayload({
          type: 'pr_review_publish_error',
          jobId: job.id,
          prNumber: trigger.prNumber,
          error: formatGitHubAuthErrorGuidance(err, { owner: trigger.owner, repo: trigger.repo })
        });
      });
    }
  }

  function resolveNonGithubForgeConfig(sourceType: string): GitForgeConfig | null {
    if (sourceType === 'gitlab' && process.env.GITLAB_TOKEN) {
      return {
        provider: 'gitlab',
        token: process.env.GITLAB_TOKEN,
        baseUrl: process.env.GITLAB_BASE_URL || db.getSetting<string>('gitHosting.gitlabBaseUrl') || undefined,
        fetchImpl: options.fetchImpl
      };
    }
    if (sourceType === 'bitbucket' && process.env.BITBUCKET_TOKEN) {
      return {
        provider: 'bitbucket',
        token: process.env.BITBUCKET_TOKEN,
        username: process.env.BITBUCKET_USERNAME || undefined,
        baseUrl: process.env.BITBUCKET_BASE_URL || db.getSetting<string>('gitHosting.bitbucketBaseUrl') || undefined,
        fetchImpl: options.fetchImpl
      };
    }
    if (sourceType === 'azure-devops' && process.env.AZURE_DEVOPS_TOKEN) {
      return {
        provider: 'azure-devops',
        token: process.env.AZURE_DEVOPS_TOKEN,
        baseUrl: process.env.AZURE_DEVOPS_BASE_URL || db.getSetting<string>('gitHosting.azureDevOpsBaseUrl') || undefined,
        fetchImpl: options.fetchImpl
      };
    }
    if (sourceType === 'gitea' && process.env.GITEA_TOKEN) {
      return {
        provider: 'gitea',
        token: process.env.GITEA_TOKEN,
        baseUrl: process.env.GITEA_BASE_URL || db.getSetting<string>('gitHosting.giteaBaseUrl') || undefined,
        fetchImpl: options.fetchImpl
      };
    }
    return null;
  }

  async function refreshPoller(): Promise<void> {
    activePoller?.stop(); activePoller = null;
    if (activeUniversalPollTimer) {
      clearInterval(activeUniversalPollTimer);
      activeUniversalPollTimer = null;
    }
    activeUniversalPoller = null;
    if (pollIntervalSeconds <= 0) return;

    const allRepos = db.listRepos().filter((r) => Boolean(r.githubOwner && r.githubRepo));
    const ghRepos = allRepos
      .filter((r) => !r.sourceType || r.sourceType === 'github' || r.sourceType === 'external_public' || r.sourceType === 'local')
      .map((r) => ({ owner: r.githubOwner!, repo: r.githubRepo! }));
    if (ghRepos.length > 0) {
      const ghClient = await resolveRepoOctokit();
      if (ghClient) {
        activePoller = new GitHubRepoPoller(ghClient.octokit, db, (trig) => handlePrEventTrigger(trig, { source: 'poll' }));
        activePoller.startPolling(ghRepos, pollIntervalSeconds);
      }
    }

    const otherForgeRepos = allRepos.filter(
      (r) => r.sourceType === 'gitlab' || r.sourceType === 'bitbucket' || r.sourceType === 'azure-devops' || r.sourceType === 'gitea'
    );
    if (otherForgeRepos.length > 0) {
      const uPoller = new UniversalForgePoller(db, (trig) => handlePrEventTrigger(trig, { source: 'poll' }));
      activeUniversalPoller = uPoller;
      const tickUniversal = async () => {
        for (const r of otherForgeRepos) {
          const cfg = resolveNonGithubForgeConfig(r.sourceType);
          if (!cfg) continue;
          await uPoller.pollRepoOnce(cfg, { owner: r.githubOwner!, repo: r.githubRepo! }).catch(() => undefined);
        }
      };
      activeUniversalPollTimer = setInterval(() => {
        void tickUniversal();
      }, pollIntervalSeconds * 1000);
      activeUniversalPollTimer.unref?.();
    }
  }

  async function pollNow(opts: { autoEnqueue?: boolean } = {}) {
    const ghClient = await resolveRepoOctokit();
    const allRemote = db.listRepos().filter((r) => Boolean(r.githubOwner && r.githubRepo));
    const ghRepos = allRemote
      .filter((r) => !r.sourceType || r.sourceType === 'github' || r.sourceType === 'external_public' || r.sourceType === 'local')
      .map((r) => ({ owner: r.githubOwner!, repo: r.githubRepo! }));
    const otherForgeRepos = allRemote.filter(
      (r) => r.sourceType === 'gitlab' || r.sourceType === 'bitbucket' || r.sourceType === 'azure-devops' || r.sourceType === 'gitea'
    );
    if (!ghClient && otherForgeRepos.length === 0) throw new Error('GitHub or remote forge credentials not configured.');
    const triggers: PrEventTrigger[] = [];
    if (ghClient && ghRepos.length > 0) {
      const poller = new GitHubRepoPoller(ghClient.octokit, db, (t) => handlePrEventTrigger(t, { source: opts.autoEnqueue ? 'manual' : 'poll' }));
      for (const r of ghRepos) triggers.push(...(await poller.pollRepoOnce(r.owner, r.repo)));
    }
    if (otherForgeRepos.length > 0) {
      const uPoller = new UniversalForgePoller(db, (t) => handlePrEventTrigger(t, { source: opts.autoEnqueue ? 'manual' : 'poll' }));
      for (const r of otherForgeRepos) {
        const cfg = resolveNonGithubForgeConfig(r.sourceType);
        if (!cfg) continue;
        triggers.push(...(await uPoller.pollRepoOnce(cfg, { owner: r.githubOwner!, repo: r.githubRepo! }).catch(() => [])));
      }
    }
    return { polledRepos: ghRepos.length + otherForgeRepos.length, triggers, pendingPrs: Array.from(pendingPrNotices.values()) };
  }

  const daemonMetrics: {
    lastIncrementalMs: number | null;
    lastFile: string | null;
    lastUpdatedAt: string | null;
    lastDiagnosticsCount: number;
  } = {
    lastIncrementalMs: null,
    lastFile: null,
    lastUpdatedAt: null,
    lastDiagnosticsCount: 0
  };
  const daemonIndexer = new TreeSitterGraphIndexer(db);

  function stopRepoAutomation(repoId: string): void {
    repoWatchEpochs.set(repoId, (repoWatchEpochs.get(repoId) ?? 0) + 1);
    void repoWatchers.get(repoId)?.close().catch(() => undefined);
    repoWatchers.delete(repoId);
    if (repoWatchTimers.has(repoId)) { clearTimeout(repoWatchTimers.get(repoId)!); repoWatchTimers.delete(repoId); }
    if (repoSweepTimers.has(repoId)) { clearInterval(repoSweepTimers.get(repoId)!); repoSweepTimers.delete(repoId); }
    repoCronJobs.get(repoId)?.stop();
    repoCronJobs.delete(repoId);
  }

  function stopAllRepoAutomation(): void {
    for (const rid of repoWatchers.keys()) {
      repoWatchEpochs.set(rid, (repoWatchEpochs.get(rid) ?? 0) + 1);
    }
    for (const w of repoWatchers.values()) void w.close().catch(() => undefined);
    repoWatchers.clear();
    for (const t of repoWatchTimers.values()) clearTimeout(t);
    repoWatchTimers.clear();
    for (const s of repoSweepTimers.values()) clearInterval(s);
    repoSweepTimers.clear();
    for (const c of repoCronJobs.values()) c.stop();
    repoCronJobs.clear();
  }

  function applyRepoAutomationRuntime(repoId: string): void {
    stopRepoAutomation(repoId);
    if (isClosing) return;
    const repo = db.getRepo(repoId); const sched = db.getRepoSchedule(repoId);
    if (!repo?.localPath || !sched || sched.paused) return;
    const epoch = (repoWatchEpochs.get(repoId) ?? 0) + 1;
    repoWatchEpochs.set(repoId, epoch);

    const handleChangedFile = (rel: string) => {
      if (isClosing) return;
      if (repoWatchTimers.has(repoId)) clearTimeout(repoWatchTimers.get(repoId)!);
      const t = setTimeout(() => {
        repoWatchTimers.delete(repoId);
        const t0 = Date.now();
        void fs.readFile(path.join(repo.localPath!, rel), 'utf8').then(async (c) => {
          await daemonIndexer.indexRepository(repoId, repo.localPath!, [rel]).catch(() => undefined);
          const secretHits = scanSecretsWithRegistry(rel, c);
          const sastHits = runBuiltinSastOnContent(rel, c);
          const constRes = await evaluateConstitutionRules({
            repoPath: repo.localPath!,
            files: [rel],
            contentByFile: new Map([[rel, c]])
          }).catch(() => ({ findings: [] }));
          const elapsedMs = Math.max(1, Date.now() - t0);
          const totalHits = secretHits.length + sastHits.length + constRes.findings.length;
          daemonMetrics.lastIncrementalMs = elapsedMs;
          daemonMetrics.lastFile = rel;
          daemonMetrics.lastUpdatedAt = new Date().toISOString();
          daemonMetrics.lastDiagnosticsCount = totalHits;
          db.upsertRepoSchedule({ repoId, lastRunAt: daemonMetrics.lastUpdatedAt });
          const lines = [
            ...secretHits.map((h) => `[${h.severity}] ${h.message}`),
            ...sastHits.map((h) => `[${h.severity}] ${h.ruleId}: ${h.message}`),
            ...constRes.findings.map((h) => `[${h.severity}] ${h.title}`)
          ];
          broadcastWsPayload({
            type: 'daemon_update',
            repoId,
            file: rel,
            elapsedMs,
            diagnosticsCount: totalHits
          });
          broadcastWsPayload({
            type: 'terminal_output',
            repoId,
            heading: `Watch Daemon (${rel} · ${elapsedMs}ms)`,
            output: totalHits === 0 ? `0 issues in ${rel} (AST + Constitution + SAST in ${elapsedMs}ms)` : lines.join('\n'),
            isError: totalHits > 0
          });
        }).catch(() => undefined);
      }, 250);
      t.unref?.(); repoWatchTimers.set(repoId, t);
    };

    if (sched.watchEnabled) {
      void createWorkspaceWatcher(repo.localPath, (changedFiles) => {
        for (const rel of changedFiles) handleChangedFile(rel);
      })
        .then(async (handle) => {
          if (isClosing || repoWatchEpochs.get(repoId) !== epoch) {
            await handle.close().catch(() => undefined);
            return;
          }
          repoWatchers.set(repoId, handle);
        })
        .catch(() => undefined);
    }

    if (sched.cronExpr && sched.cronExpr.trim()) {
      try {
        const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
        const job = new Cron(
          sched.cronExpr.trim(),
          { timezone: tz, unref: true },
          () => {
            if (isClosing) return;
            const nextRun = job.nextRun()?.toISOString() ?? null;
            db.upsertRepoSchedule({ repoId, lastRunAt: new Date().toISOString(), nextRunAt: nextRun });
            queue.enqueueScan({ repoId, repoPath: repo.localPath!, target: 'directory', mode: 'security' });
          }
        );
        repoCronJobs.set(repoId, job);
      } catch {
        // Ignore invalid cron expression
      }
    } else if (sched.intervalMinutes > 0) {
      const iv = setInterval(() => { if (!isClosing) { db.upsertRepoSchedule({ repoId, lastRunAt: new Date().toISOString(), nextRunAt: new Date(Date.now() + sched.intervalMinutes * 60_000).toISOString() }); queue.enqueueScan({ repoId, repoPath: repo.localPath!, target: 'directory', mode: 'security' }); } }, Math.max(60_000, sched.intervalMinutes * 60_000));
      iv.unref?.(); repoSweepTimers.set(repoId, iv);
    }
  }

  return {
    pendingPrNotices,
    repoWatchers,
    repoSweepTimers,
    daemonMetrics,
    trackBackgroundTask,
    handlePrEventTrigger,
    refreshPoller,
    pollNow,
    stopRepoAutomation,
    stopAllRepoAutomation,
    applyRepoAutomationRuntime,
    setPollIntervalSeconds: (s: number) => { pollIntervalSeconds = s; },
    getPollIntervalSeconds: () => pollIntervalSeconds,
    isPollerActive: () => Boolean(activePoller || activeUniversalPoller),
    isServerClosing: () => isClosing,
    shutdown: async () => {
      isClosing = true;
      activePoller?.stop();
      activePoller = null;
      if (activeUniversalPollTimer) { clearInterval(activeUniversalPollTimer); activeUniversalPollTimer = null; }
      activeUniversalPoller = null;
      stopAllRepoAutomation();
      await Promise.allSettled(Array.from(inFlightTriggers));
    }
  };
}
