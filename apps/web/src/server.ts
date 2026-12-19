import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import fastifyRateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import fastifyWebsocket from '@fastify/websocket';
import {
  ByokAiClient,
  CURATED_AI_MODELS,
  CodePulseDatabase,
  getFlightRecorder,
  loadCodePulseRepoConfig,
  persistEnvVariables,
  resolveAiConfigFromEnv,
  shutdownSmtSolver,
  type AiProfileRecord,
  type AiProviderConfig,
  type AiProviderKind
} from '@codepulse-oss/core';
import type { Octokit } from '@octokit/rest';
import {
  commitAndPushBatchPrFix,
  createRepoOctokitClient,
  describeGitHubCommentIdentity,
  forkFixAndOpenContributionPr,
  formatGitHubAuthErrorGuidance,
  listOpenPullRequests,
  publishPrReview,
  resolveGitHubAuth,
  submitHumanReviewedPrFeedback
} from '@codepulse-oss/github';
import { CODEPULSE_MCP_TOOL_COUNT, JobQueueManager, handleMcpHttpRequest } from '@codepulse-oss/mcp';
import { createPollerAndAutomationRuntime } from './poller-runtime.js';
import {
  type CodePulseAppInstance,
  type PendingPrNotice,
  type ServerOptions,
  type WebServerContext,
  maskSecretTail,
  verifyAuthToken
} from './routes/context.js';
import { registerReposAndJobsRoutes } from './routes/repos-jobs.js';
import { registerExportsAndAutofixRoutes } from './routes/exports-autofix.js';
import { registerWorkspaceIntelligenceRoutes } from './routes/workspace-intelligence.js';
import { registerSecurityRadarRoutes } from './routes/security-radar.js';
import { registerSettingsVaultRoutes } from './routes/settings-vault.js';
import { registerTelemetryAndStorageRoutes } from './routes/telemetry-storage.js';
import { registerGithubChatRoutes } from './routes/github-chat.js';
import { registerForgesAndUpdaterRoutes } from './routes/forges-updater.js';
import { registerTerminalRoutes } from './routes/terminal.js';
import { registerCreditsAndTestingRoutes } from './routes/credits.js';
import { registerTeamEnterpriseRoutes } from './routes/team-enterprise.js';
import { LOOPBACK_ORIGIN_NAMES, registerSecurityMiddleware } from './middleware/auth-rbac.js';
import { registerFlightRecorderHooks } from './middleware/flight-recorder-hook.js';
import { dispatchTeamScanAlerts, type AlertChannelConfig } from './notifications/alert-notifiers.js';

export type {
  CodePulseAppInstance,
  DesktopBridge,
  DesktopPreferences,
  PendingPrNotice,
  SecretVaultAdapter,
  ServerOptions,
  UpdateStatusPayload
} from './routes/context.js';
export { CURATED_AI_MODELS };

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function readServerPackageVersion(): string {
  try {
    const raw = fsSync.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8');
    const parsed = JSON.parse(raw) as { version?: string };
    if (typeof parsed.version === 'string' && parsed.version.trim()) return parsed.version.trim();
  } catch {
    // Fallback cleanly if packaged standalone without adjacent package.json
  }
  return '3.4.1';
}

export async function createCodePulseServer(options: ServerOptions = {}): Promise<CodePulseAppInstance> {
  const port = options.port ?? Number(process.env.CODEPULSE_PORT ?? 4310);
  const host = options.host ?? process.env.CODEPULSE_HOST ?? '127.0.0.1';
  const dbPath = options.dbPath ?? process.env.CODEPULSE_DB_PATH ?? path.join(process.cwd(), '.codepulse', 'codepulse.db');
  const envPath = options.envPath ?? path.join(process.cwd(), '.env');
  const reposCacheRoot =
    process.env.CODEPULSE_REPOS_CACHE?.trim() ||
    (dbPath === ':memory:'
      ? path.join(process.cwd(), '.codepulse', 'repos')
      : path.join(path.dirname(path.resolve(dbPath)), 'repos'));
  const authToken = options.authToken ?? (process.env.CODEPULSE_AUTH_TOKEN || undefined);
  const publicDir = options.publicDir ?? process.env.CODEPULSE_PUBLIC_DIR ?? path.resolve(__dirname, '../public');
  const appVer = options.appVersion ?? readServerPackageVersion();

  const db = new CodePulseDatabase(dbPath);
  const queue = new JobQueueManager(db, options.concurrency, appVer);
  const app = Fastify({ logger: false });

  function isSubPath(baseDir: string, targetPath: string): boolean {
    const normalizeWin = (p: string) =>
      process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p);
    const rel = path.relative(normalizeWin(baseDir), normalizeWin(targetPath));
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  }

  function resolveHttpWorkspacePath(candidate: string | undefined, repoLocalPath?: string | null): string | undefined {
    if (!candidate) return repoLocalPath ?? undefined;
    if (candidate.includes('\0')) throw new Error('Invalid workspace path');
    const resolved = path.resolve(candidate);
    const allowedRoots: string[] = [process.cwd(), reposCacheRoot, os.tmpdir()];
    for (const r of db.listRepos()) {
      if (r.localPath) allowedRoots.push(r.localPath);
    }
    for (const rawBase of allowedRoots) {
      if (isSubPath(rawBase, resolved)) return resolved;
    }
    throw new Error('Workspace path must reside within a registered repository, workspace root, cache, or temp directory.');
  }

  const wsClients = new Set<{ send: (data: string) => void }>();

  const broadcastWsPayload = (payloadObj: unknown) => {
    const payload = JSON.stringify(payloadObj);
    for (const client of wsClients) {
      try {
        client.send(payload);
      } catch {
        wsClients.delete(client);
      }
    }
  };
  const profileEnvPrefix = (profileId: string) => `CODEPULSE_PROFILE_${profileId.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;

  async function persistSecretsRecord(updates: Record<string, string | undefined>): Promise<void> {
    const cleanUpdates: Record<string, string> = {};
    for (const [k, v] of Object.entries(updates)) {
      if (v !== undefined) {
        cleanUpdates[k] = v;
        process.env[k] = v;
      }
    }
    if (Object.keys(cleanUpdates).length === 0) return;
    if (options.secretVault) await options.secretVault.saveSecrets(cleanUpdates);
    else await persistEnvVariables(envPath, cleanUpdates);
  }

  function sanitizeProfileForApi(p: AiProfileRecord): AiProfileRecord {
    const prefix = profileEnvPrefix(p.id);
    const key = process.env[`${prefix}_KEY`];
    return { ...p, hasApiKey: Boolean(key && key.length > 0), maskedKey: maskSecretTail(key), hasCustomHeaders: Boolean(process.env[`${prefix}_HEADERS`]) };
  }

  function resolveActiveAiConfig(overrides: Partial<AiProviderConfig> & { profileId?: string } = {}): AiProviderConfig {
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const active = profiles.find((p) => p.id === (overrides.profileId || db.getSetting<string>('ai.activeProfileId', '')));
    const provider = overrides.provider ?? active?.provider ?? db.getSetting<AiProviderKind>('ai.provider');
    const model = overrides.model ?? active?.model ?? db.getSetting<string>('ai.model');
    const fastModel = overrides.fastModel ?? active?.fastModel ?? db.getSetting<string>('ai.fastModel');
    const baseUrl = overrides.baseUrl !== undefined ? overrides.baseUrl : active?.baseUrl ?? db.getSetting<string>('ai.baseUrl');
    const timeoutSec = active?.timeoutSec ?? db.getSetting<number>('ai.timeoutSec', 90) ?? 90;
    const prefix = active ? profileEnvPrefix(active.id) : '';
    let customHeaders = overrides.customHeaders;
    if (!customHeaders && prefix && process.env[`${prefix}_HEADERS`]) {
      try { customHeaders = JSON.parse(process.env[`${prefix}_HEADERS`] || '{}') as Record<string, string>; } catch { /* ignore */ }
    }
    return resolveAiConfigFromEnv({
      ...overrides,
      ...(provider ? { provider } : {}),
      ...(model ? { model } : {}),
      ...(fastModel ? { fastModel } : {}),
      ...(baseUrl ? { baseUrl } : {}),
      ...(prefix && !overrides.apiKey && process.env[`${prefix}_KEY`] ? { apiKey: process.env[`${prefix}_KEY`] } : {}),
      ...(customHeaders ? { customHeaders } : {}),
      ...(active?.temperature !== undefined ? { temperature: active.temperature } : {}),
      ...(active?.maxOutputTokens ? { maxOutputTokens: active.maxOutputTokens } : {}),
      timeoutMs: overrides.timeoutMs ?? timeoutSec * 1000,
      airGapMode: overrides.airGapMode ?? (db.getSetting<boolean>('network.airGapMode', false) === true),
      proxyUrl: overrides.proxyUrl ?? (db.getSetting<string>('network.proxyUrl', '') || undefined),
      privacyFirewall: overrides.privacyFirewall ?? active?.privacyFirewall ?? (db.getSetting<boolean>('ai.privacyFirewall', true) !== false)
    });
  }

  async function resolveRepoOctokit(
    opts?: number | { installationId?: number; owner?: string; repo?: string; preferUserAuth?: boolean }
  ): Promise<{ octokit: Octokit; token?: string; authMode?: string } | null> {
    if (options.octokitOverride) return { octokit: options.octokitOverride, token: process.env.GITHUB_TOKEN, authMode: 'pat' };
    const norm = typeof opts === 'number' ? { installationId: opts } : (opts ?? {});
    return createRepoOctokitClient(norm);
  }

  const runtime = createPollerAndAutomationRuntime({
    db,
    queue,
    options,
    reposCacheRoot,
    resolveRepoOctokit,
    resolveActiveAiConfig,
    broadcastWsPayload
  });

  app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    const raw = typeof body === 'string' ? body : body.toString('utf8');
    (req as { rawBody?: string }).rawBody = raw;
    try { done(null, raw ? JSON.parse(raw) : {}); } catch (err) { done(err as Error, undefined); }
  });
  await app.register(fastifyRateLimit, { global: true, max: 1000, timeWindow: '1 minute' });
  await app.register(fastifyWebsocket);
  try { await fs.access(publicDir); await app.register(fastifyStatic, { root: publicDir, prefix: '/' }); } catch { /* optional */ }

  const { isLoopbackServer } = registerSecurityMiddleware(app, { host, authToken, db });
  registerFlightRecorderHooks(app);

  app.all('/mcp', async (request, reply) => {
    reply.hijack();
    await handleMcpHttpRequest(
      {
        db,
        queue,
        fetchImpl: options.fetchImpl,
        githubOps: {
          listPullRequests: async ({ owner, repo }) => {
            const ghClient = await resolveRepoOctokit({ owner, repo });
            if (!ghClient) {
              throw new Error('GitHub auth required for private repos or set GITHUB_TOKEN.');
            }
            const pulls = await listOpenPullRequests(ghClient.octokit, owner, repo);
            return pulls as unknown as Array<Record<string, unknown>>;
          },
          postPrReview: async (opts) => {
            const ghClient = await resolveRepoOctokit({ owner: opts.owner, repo: opts.repo });
            if (!ghClient) {
              throw new Error('Connect GitHub (App / PAT / gh CLI) to post PR feedback.');
            }
            try {
              if (opts.jobId && !opts.summaryMarkdown) {
                const job = db.getJob(opts.jobId);
                if (!job?.resultJson) throw new Error(`Completed job ${opts.jobId} not found.`);
                const pr = await ghClient.octokit.pulls.get({ owner: opts.owner, repo: opts.repo, pull_number: opts.prNumber });
                const diffRes = await ghClient.octokit.pulls.get({
                  owner: opts.owner,
                  repo: opts.repo,
                  pull_number: opts.prNumber,
                  mediaType: { format: 'diff' }
                });
                const repoCfg = opts.repoPath ? await loadCodePulseRepoConfig(opts.repoPath) : { attribution: undefined, prReview: undefined };
                const botBrokerUrl = db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') || undefined;
                return (await publishPrReview({
                  octokit: ghClient.octokit,
                  owner: opts.owner,
                  repo: opts.repo,
                  prNumber: opts.prNumber,
                  commitSha: pr.data.head.sha,
                  output: job.resultJson,
                  prDiffText: String(diffRes.data),
                  attribution: repoCfg.attribution,
                  maxInlineComments: repoCfg.prReview?.inlineLimit,
                  authMode: ghClient.authMode,
                  userToken: ghClient.token,
                  botBrokerUrl,
                  airGapMode: db.getSetting<boolean>('network.airGapMode', false) === true,
                  fetchImpl: options.fetchImpl
                })) as unknown as Record<string, unknown>;
              }
              return (await submitHumanReviewedPrFeedback({
                octokit: ghClient.octokit,
                owner: opts.owner,
                repo: opts.repo,
                prNumber: opts.prNumber,
                summaryMarkdown: opts.summaryMarkdown,
                inlineComments: opts.inlineComments ?? [],
                humanConfirmed: Boolean(opts.humanConfirmed)
              })) as unknown as Record<string, unknown>;
            } catch (err) {
              throw new Error(formatGitHubAuthErrorGuidance(err, { owner: opts.owner, repo: opts.repo }));
            }
          },
          createFixPr: async (opts) => {
            const ghClient = await resolveRepoOctokit({ preferUserAuth: true, owner: opts.owner, repo: opts.repo });
            if (!ghClient) {
              throw new Error('Connect user GitHub account (Device Flow / PAT / gh CLI) to fork & open a Fix PR.');
            }
            try {
              return (await forkFixAndOpenContributionPr({
                octokit: ghClient.octokit,
                repoPath: opts.repoPath,
                upstreamOwner: opts.owner,
                upstreamRepo: opts.repo,
                defaultBranch: opts.defaultBranch || 'main',
                branchName: opts.branchName,
                selectedFiles: opts.selectedFiles,
                prTitle: opts.prTitle,
                prBody: opts.prBody,
                commitMessage: opts.commitMessage,
                token: ghClient.token,
                humanConfirmed: opts.humanConfirmed,
                waitForkReadyMs: options.octokitOverride ? 0 : 20_000
              })) as unknown as Record<string, unknown>;
            } catch (err) {
              throw new Error(formatGitHubAuthErrorGuidance(err, { owner: opts.owner, repo: opts.repo }));
            }
          },
          publishJobPrReview: async (opts) => {
            const ghClient = await resolveRepoOctokit({ owner: opts.owner, repo: opts.repo });
            if (!ghClient) return;
            const done = await queue.waitForJob(opts.jobId, 180_000);
            if (!done.resultJson) return;
            const pr = await ghClient.octokit.pulls.get({ owner: opts.owner, repo: opts.repo, pull_number: opts.prNumber });
            const diffRes = await ghClient.octokit.pulls.get({
              owner: opts.owner,
              repo: opts.repo,
              pull_number: opts.prNumber,
              mediaType: { format: 'diff' }
            });
            const repoCfg = opts.repoPath ? await loadCodePulseRepoConfig(opts.repoPath) : { attribution: undefined, prReview: undefined };
            const botBrokerUrl = db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') || undefined;
            await publishPrReview({
              octokit: ghClient.octokit,
              owner: opts.owner,
              repo: opts.repo,
              prNumber: opts.prNumber,
              commitSha: pr.data.head.sha,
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
          }
        }
      },
      request.raw,
      reply.raw,
      request.body
    );
  });
  let lastScanFlightMsg = '';
  const unsubQueueWs = queue.subscribe((ev) => {
    const activeJobs = queue.getActiveCount();
    const queuedJobs = queue.getPendingCount();
    const concurrency = queue.concurrency;
    const evType = (ev as { type?: string }).type || 'job_update';
    const progressEvent = (ev as { progressEvent?: { stage?: string; progress?: number; message?: string } }).progressEvent;
    const evMsg =
      progressEvent?.message ||
      (ev as { message?: string; status?: string; slice?: string }).message ||
      (ev as { slice?: string }).slice ||
      (ev as { status?: string }).status ||
      '';
    const isLifecycle =
      evType === 'job_created' ||
      evType === 'job_completed' ||
      evType === 'job_failed' ||
      evType === 'job_cancelled';
    const formattedMsg = progressEvent
      ? `[job:${ev.jobId}]${progressEvent.stage ? ` [${progressEvent.stage}]` : ''}${typeof progressEvent.progress === 'number' ? ` (${progressEvent.progress}%)` : ''} ${evMsg}`
      : `[job:${ev.jobId}] ${evMsg || evType}`;
    if (isLifecycle || (evMsg && formattedMsg !== lastScanFlightMsg)) {
      lastScanFlightMsg = formattedMsg;
      getFlightRecorder().record({
        level: evType === 'job_failed' ? 'error' : evType === 'job_cancelled' ? 'warn' : 'info',
        source: 'scan',
        event: evType,
        message: formattedMsg
      });
    }
    broadcastWsPayload({ ...ev, activeJobs, queuedJobs, activeCount: activeJobs, pendingCount: queuedJobs, concurrency });
    broadcastWsPayload({
      type: 'queue_update',
      jobId: ev.jobId,
      activeJobs,
      queuedJobs,
      activeCount: activeJobs,
      pendingCount: queuedJobs,
      concurrency
    });
  });
  app.get('/ws', { websocket: true }, (socket, request) => {
    if (isLoopbackServer && request.headers.origin) {
      const originHdr = request.headers.origin;
      try {
        const oh = new URL(originHdr).hostname.toLowerCase().replace(/^\[|\]$/g, '');
        if (!LOOPBACK_ORIGIN_NAMES.has(oh)) { socket.close(4003, 'Cross-origin WebSocket rejected'); return; }
      } catch {
        socket.close(4003, 'Invalid Origin');
        return;
      }
    }
    if (authToken) {
      const candidate = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim() || new URL(request.url, 'http://localhost').searchParams.get('token') || '';
      if (!verifyAuthToken(candidate, authToken)) { socket.close(4001, 'Unauthorized'); return; }
    }
    wsClients.add(socket);
    socket.on('close', () => wsClients.delete(socket));
    socket.on('error', () => wsClients.delete(socket));
  });

  app.get('/api/health', async () => {
    const aiCfg = resolveActiveAiConfig();
    const activeProfile = (db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? []).find((p) => p.id === db.getSetting<string>('ai.activeProfileId', ''));
    const ghIdentity = await describeGitHubCommentIdentity({
      appSlug: db.getSetting<string>('github.appSlug') || process.env.GITHUB_APP_SLUG || 'codepulsebot',
      botBrokerUrl: db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') || '',
      airGapMode: Boolean(aiCfg.airGapMode)
    });
    return { ok: true, version: appVer, platform: process.platform, node: process.version, concurrency: queue.concurrency, activeJobs: queue.getActiveCount(), pendingJobs: queue.getPendingCount(), queuedJobs: queue.getPendingCount(), aiProvider: aiCfg.provider, aiModel: aiCfg.model, aiConfigured: new ByokAiClient(aiCfg).isConfigured(), activeProfileId: activeProfile?.id ?? '', activeProfileName: activeProfile?.name ?? '', airGapMode: Boolean(aiCfg.airGapMode), githubConnected: Boolean((await resolveGitHubAuth()) || options.octokitOverride), githubAuthMode: options.octokitOverride ? 'pat' : ghIdentity.githubAuthMode, githubBotSlug: ghIdentity.githubBotSlug, githubPostsAs: ghIdentity.postsAsLabel, githubIsBotIdentity: ghIdentity.isBotIdentity, reposCount: db.listRepos().length, isDesktop: Boolean(options.desktopBridge), authRequired: Boolean(authToken), mcpToolCount: CODEPULSE_MCP_TOOL_COUNT };
  });

  app.get('/api/daemon/status', async () => ({
    watchingCount: runtime.repoWatchers.size,
    ...runtime.daemonMetrics
  }));

  const automationHandles = {
    watchCount: () => runtime.repoWatchers.size,
    sweepCount: () => runtime.repoSweepTimers.size,
    hasWatcher: (id: string) => runtime.repoWatchers.has(id),
    hasSweep: (id: string) => runtime.repoSweepTimers.has(id)
  };

  const ctx: WebServerContext = {
    app, db, queue, options, appVer, host, port, envPath, reposCacheRoot, authToken, pendingPrNotices: runtime.pendingPrNotices,
    resolveHttpWorkspacePath, resolveRepoOctokit, resolveActiveAiConfig, persistSecretsRecord, profileEnvPrefix, sanitizeProfileForApi,
    broadcastWsPayload, trackBackgroundTask: runtime.trackBackgroundTask, handlePrEventTrigger: runtime.handlePrEventTrigger, refreshPoller: runtime.refreshPoller, pollNow: runtime.pollNow,
    setPollIntervalSeconds: runtime.setPollIntervalSeconds, getPollIntervalSeconds: runtime.getPollIntervalSeconds,
    isPollerActive: runtime.isPollerActive,
    applyRepoAutomationRuntime: runtime.applyRepoAutomationRuntime, stopRepoAutomation: runtime.stopRepoAutomation, stopAllRepoAutomation: runtime.stopAllRepoAutomation, isServerClosing: runtime.isServerClosing
  };

  registerReposAndJobsRoutes(app, ctx);
  registerExportsAndAutofixRoutes(app, ctx);
  registerWorkspaceIntelligenceRoutes(app, ctx);
  registerSecurityRadarRoutes(app, ctx, automationHandles);
  registerSettingsVaultRoutes(app, ctx, automationHandles);
  registerTelemetryAndStorageRoutes(app, ctx);
  registerGithubChatRoutes(app, ctx);
  registerForgesAndUpdaterRoutes(app, ctx);
  registerTerminalRoutes(app, ctx);
  registerCreditsAndTestingRoutes(app, ctx);
  registerTeamEnterpriseRoutes(app, ctx);

  // Dispatch Team Alert Notifiers when completed jobs fail merge gate or encounter scan failure
  const unsubAlerts = queue.subscribe((ev) => {
    const evType = (ev as { type?: string }).type || '';
    if (evType !== 'job_completed' && evType !== 'job_failed') return;
    const channels = db.getSetting<AlertChannelConfig[]>('team.alertChannels', []) ?? [];
    if (!channels.some((c) => c.enabled)) return;
    const job = db.getJob(ev.jobId);
    if (!job) return;
    if (evType === 'job_completed' && job.mergeGatePassed !== false) return;
    const repoRec = db.getRepo(job.repoId);
    void dispatchTeamScanAlerts({
      channels,
      airGapMode: db.getSetting<boolean>('network.airGapMode', false) === true,
      fetchImpl: options.fetchImpl,
      event: {
        repoName: repoRec?.name || job.repoId,
        jobId: job.id,
        verdict: job.verdict || (evType === 'job_failed' ? 'failed' : 'needs-attention'),
        blockersCount: job.resultJson?.merge_gate?.blockers_count ?? (evType === 'job_failed' ? 1 : 0),
        highCount: job.resultJson?.merge_gate?.high_count ?? 0,
        summary: job.summary || job.errorMessage || 'Merge gate failed'
      }
    }).catch(() => undefined);
  });

  await runtime.refreshPoller();
  await app.listen({ port, host });
  const addr = app.server.address();
  const url = `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${typeof addr === 'object' && addr ? addr.port : port}`;
  return {
    app, db, queue, url, pollNow: runtime.pollNow,
    close: async () => {
      unsubQueueWs(); unsubAlerts(); wsClients.clear();
      await runtime.shutdown();
      await queue.shutdown();
      await shutdownSmtSolver().catch(() => undefined);
      await app.close(); db.close();
    }
  };
}
