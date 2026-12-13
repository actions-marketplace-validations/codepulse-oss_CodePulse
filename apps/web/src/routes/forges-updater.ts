import type { FastifyInstance } from 'fastify';
import { maskSecrets } from '@codepulse-oss/core';
import {
  FORGE_SETUP_GUIDES,
  UniversalForgePoller,
  buildGitHubAppManifest,
  createWebhookRouter,
  exchangeGitHubAppManifestCode,
  getForgeProvider,
  listSupportedForges,
  persistGitHubAppCredentialsToEnv,
  renderGitHubManifestRedirectHtml,
  verifyGitHubWebhookSignature,
  type GitForgeConfig,
  type GitForgeId
} from '@codepulse-oss/github';
import { maskSecretTail, type UpdateStatusPayload, type WebServerContext } from './context.js';

export function registerForgesAndUpdaterRoutes(app: FastifyInstance, ctx: WebServerContext): void {
  const {
    db,
    options,
    appVer,
    host,
    port,
    envPath,
    persistSecretsRecord,
    trackBackgroundTask,
    handlePrEventTrigger,
    refreshPoller,
    isServerClosing
  } = ctx;

  // --- Desktop Native Controls & In-App Auto-Updater ---
  const currentVersion = options.appVersion ?? appVer;

  app.get('/api/app/update-status', async () => {
    if (options.desktopBridge) {
      return options.desktopBridge.getUpdateStatus();
    }
    return {
      currentVersion,
      status: 'up-to-date',
      isDesktop: false
    } satisfies UpdateStatusPayload;
  });

  app.post('/api/app/update-check', async () => {
    if (options.desktopBridge) {
      return options.desktopBridge.checkForUpdates();
    }
    return { currentVersion, status: 'up-to-date', isDesktop: false } satisfies UpdateStatusPayload;
  });

  app.post('/api/app/update-download', async () => {
    if (options.desktopBridge) {
      return options.desktopBridge.downloadUpdate();
    }
    return { currentVersion, status: 'up-to-date', isDesktop: false } satisfies UpdateStatusPayload;
  });

  app.post('/api/app/update-cancel', async () => {
    if (options.desktopBridge?.cancelUpdateDownload) {
      return options.desktopBridge.cancelUpdateDownload();
    }
    return { currentVersion, status: 'up-to-date', isDesktop: false } satisfies UpdateStatusPayload;
  });

  app.post('/api/app/update-install', async () => {
    if (options.desktopBridge) {
      options.desktopBridge.installUpdateAndRestart();
      return { ok: true };
    }
    return { ok: false, error: 'Restart only supported in Desktop App.' };
  });

  app.post('/api/desktop/pick-folder', async () => {
    if (options.desktopBridge?.pickLocalFolder) {
      const folder = await options.desktopBridge.pickLocalFolder();
      return { folder };
    }
    return { folder: null };
  });

  // --- GitHub App 1-Click Manifest Setup & Webhook Receiver ---
  app.get('/api/github/app-manifest', async (request, reply) => {
    const q = request.query as { org?: string; appName?: string; webhookUrl?: string; format?: string; baseUrl?: string };
    const reqProto = (request.headers['x-forwarded-proto'] as string) || 'http';
    const reqHost = (request.headers['x-forwarded-host'] as string) || request.headers.host || `${host}:${port}`;
    const baseUrl = q.baseUrl ?? `${reqProto}://${reqHost}`;

    if (q.format === 'json') {
      return buildGitHubAppManifest({
        baseUrl,
        org: q.org,
        appName: q.appName,
        webhookUrl: q.webhookUrl
      });
    }

    const html = renderGitHubManifestRedirectHtml({
      baseUrl,
      org: q.org,
      appName: q.appName,
      webhookUrl: q.webhookUrl
    });
    return reply.type('text/html; charset=utf-8').send(html);
  });

  app.get('/api/github/app-callback', async (request, reply) => {
    const q = request.query as { code?: string };
    if (!q.code) {
      return reply.code(400).send({ error: 'Missing ?code parameter from GitHub App Manifest callback.' });
    }
    try {
      const creds = await exchangeGitHubAppManifestCode(q.code, options.fetchImpl);
      process.env.GITHUB_APP_ID = creds.appId;
      process.env.GITHUB_WEBHOOK_SECRET = creds.webhookSecret;
      process.env.GITHUB_APP_PRIVATE_KEY = creds.privateKey;
      if (creds.slug) {
        process.env.GITHUB_APP_SLUG = creds.slug;
        db.setSetting('github.appSlug', creds.slug);
      }
      if (options.secretVault) {
        await persistSecretsRecord({
          GITHUB_APP_ID: creds.appId,
          GITHUB_WEBHOOK_SECRET: creds.webhookSecret,
          GITHUB_APP_PRIVATE_KEY: creds.privateKey.replace(/\r?\n/g, '\\n'),
          ...(creds.slug ? { GITHUB_APP_SLUG: creds.slug } : {})
        }).catch(() => undefined);
      } else {
        await persistGitHubAppCredentialsToEnv(envPath, creds);
      }
      void refreshPoller().catch(() => undefined);
      const maskedId = `${creds.appId}`;
      const appSlug = creds.slug || 'codepulsebot';
      const installUrl = `https://github.com/apps/${encodeURIComponent(appSlug)}/installations/new`;
      return reply.type('text/html; charset=utf-8').send(`<!DOCTYPE html>
<html lang="en"><body style="background:#0b0f17;color:#e6edf7;font-family:system-ui,sans-serif;padding:40px;line-height:1.55;">
  <h2>CodePulse GitHub App Connected</h2>
  <p>App ID: <code>${maskedId}</code>${creds.slug ? ` (<code>${creds.slug}[bot]</code>)` : ''}</p>
  <p>Credentials are hydrated in memory and saved securely to local storage/<code>.env</code> (masked in UI, never committed).</p>
  <p style="margin:18px 0;">
    <a href="${installUrl}" target="_blank" rel="noreferrer" style="display:inline-block;padding:10px 18px;border-radius:8px;background:#2563eb;color:#ffffff;font-weight:600;text-decoration:none;">Install ${appSlug}[bot] on Your Repositories &rarr;</a>
  </p>
  <p><a href="/" style="color:#60a5fa;">Return to CodePulse Cockpit</a></p>
</body></html>`);
    } catch (err) {
      return reply.code(502).send({ error: (err as Error).message });
    }
  });

  app.post('/api/webhooks/github', async (request, reply) => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET;
    if (!secret) return reply.code(400).send({ error: 'GITHUB_WEBHOOK_SECRET not configured' });

    const rawPayload = (request as { rawBody?: string }).rawBody ?? JSON.stringify(request.body ?? {});
    const signatureHeader = request.headers['x-hub-signature-256'] as string | undefined;
    if (!verifyGitHubWebhookSignature(secret, rawPayload, signatureHeader)) {
      return reply.code(401).send({ error: 'Invalid X-Hub-Signature-256 webhook signature' });
    }

    const webhooks = createWebhookRouter(secret, (trigger) => {
      if (isServerClosing()) return;
      trackBackgroundTask(handlePrEventTrigger(trigger, { source: 'webhook' }).catch(() => undefined));
    });

    await webhooks.verifyAndReceive({
      id: String(request.headers['x-github-delivery'] ?? ''),
      name: String(request.headers['x-github-event'] ?? '') as never,
      signature: signatureHeader ?? '',
      payload: rawPayload
    });
    return { ok: true };
  });

  // --- Universal Multi-Forge Registry, Auth Tester, PR Publisher & Webhooks ---
  const buildForgeConfigForProvider = (providerId: GitForgeId, overrides?: Partial<GitForgeConfig>): GitForgeConfig => {
    const tokenByProvider: Record<GitForgeId, string> = {
      github: process.env.GITHUB_TOKEN || '',
      gitlab: process.env.GITLAB_TOKEN || '',
      bitbucket: process.env.BITBUCKET_TOKEN || '',
      'azure-devops': process.env.AZURE_DEVOPS_TOKEN || '',
      gitea: process.env.GITEA_TOKEN || '',
      'generic-git': ''
    };
    const baseUrlByProvider: Record<GitForgeId, string | undefined> = {
      github: undefined,
      gitlab: process.env.GITLAB_BASE_URL || db.getSetting<string>('gitHosting.gitlabBaseUrl') || 'https://gitlab.com',
      bitbucket: process.env.BITBUCKET_BASE_URL || db.getSetting<string>('gitHosting.bitbucketBaseUrl') || 'https://api.bitbucket.org/2.0',
      'azure-devops': process.env.AZURE_DEVOPS_BASE_URL || db.getSetting<string>('gitHosting.azureDevOpsBaseUrl') || 'https://dev.azure.com',
      gitea: process.env.GITEA_BASE_URL || db.getSetting<string>('gitHosting.giteaBaseUrl') || 'https://codeberg.org',
      'generic-git': undefined
    };
    return {
      provider: providerId,
      token: overrides?.token ?? tokenByProvider[providerId] ?? '',
      username: overrides?.username ?? (providerId === 'bitbucket' ? process.env.BITBUCKET_USERNAME : undefined),
      baseUrl: overrides?.baseUrl ?? baseUrlByProvider[providerId],
      organization: overrides?.organization,
      project: overrides?.project,
      fetchImpl: options.fetchImpl
    };
  };

  app.get('/api/forges', async () => {
    const forges = listSupportedForges().map((entry) => {
      const cfg = buildForgeConfigForProvider(entry.id);
      return {
        id: entry.id,
        displayName: entry.displayName,
        connected: entry.id === 'generic-git' ? true : Boolean(cfg.token),
        maskedToken: maskSecretTail(cfg.token),
        baseUrl: cfg.baseUrl ?? '',
        username: cfg.username ?? '',
        guide: FORGE_SETUP_GUIDES[entry.id]
      };
    });
    return { forges, guides: FORGE_SETUP_GUIDES };
  });

  app.post('/api/forges/test', async (request, reply) => {
    const body = (request.body ?? {}) as {
      forge?: GitForgeId;
      token?: string;
      baseUrl?: string;
      username?: string;
      organization?: string;
    };
    const forgeId = (body.forge || 'github') as GitForgeId;
    try {
      const adapter = getForgeProvider(forgeId);
      const cfg = buildForgeConfigForProvider(forgeId, {
        token: body.token,
        baseUrl: body.baseUrl,
        username: body.username,
        organization: body.organization
      });
      const identity = await adapter.verifyConnection(cfg);
      return { ok: true, identity };
    } catch (err) {
      return reply.code(400).send({ ok: false, error: maskSecrets((err as Error).message) });
    }
  });

  app.get('/api/forges/:provider/repos', async (request, reply) => {
    const { provider } = request.params as { provider: GitForgeId };
    try {
      const adapter = getForgeProvider(provider);
      const cfg = buildForgeConfigForProvider(provider);
      if (provider !== 'generic-git' && !cfg.token) {
        return reply.code(400).send({ error: `${provider} token is not configured in Settings -> Git Forges.` });
      }
      const repos = await adapter.listRepositories(cfg);
      return { provider, repos };
    } catch (err) {
      return reply.code(502).send({ error: maskSecrets((err as Error).message) });
    }
  });

  app.post('/api/forges/post-review', async (request, reply) => {
    const body = (request.body ?? {}) as { repoId?: string; jobId?: string; prNumber?: number; headSha?: string };
    const repo = body.repoId ? db.getRepo(body.repoId) : null;
    if (!repo || !repo.githubOwner || !repo.githubRepo) {
      return reply.code(404).send({ error: 'Connected forge repository not found.' });
    }
    const prNumber = Number(body.prNumber || 0);
    if (!Number.isInteger(prNumber) || prNumber <= 0) {
      return reply.code(400).send({ error: 'Valid prNumber / MR number is required.' });
    }
    const job = body.jobId
      ? db.getJob(body.jobId)
      : db.listJobs(50).find((j) => j.repoId === repo.id && j.status === 'completed') ?? null;
    if (!job?.resultJson) {
      return reply.code(404).send({ error: 'No completed scan output found to publish.' });
    }
    const forgeId: GitForgeId =
      repo.sourceType === 'gitlab' ||
      repo.sourceType === 'bitbucket' ||
      repo.sourceType === 'azure-devops' ||
      repo.sourceType === 'gitea' ||
      repo.sourceType === 'generic-git'
        ? repo.sourceType
        : 'github';
    const cfg = buildForgeConfigForProvider(forgeId);
    if (forgeId !== 'generic-git' && !cfg.token) {
      return reply.code(400).send({ error: `${forgeId} token not configured in Settings.` });
    }

    const poller = new UniversalForgePoller(db, () => undefined);
    const findings = job.resultJson.findings.map((f) => ({
      file: f.file,
      line: f.line_start || 1,
      severity: f.severity,
      title: f.title,
      body: f.body,
      recommendation: f.recommendation,
      patchSuggestion: f.patch_suggestion
    }));
    const receipt = `### CodePulse Guarantee Receipt\n- **Status:** ${job.resultJson.verdict.toUpperCase()} (${job.resultJson.findings.length} finding(s))\n- **Summary:** ${job.resultJson.summary}\n`;
    const gateStatus = {
      state: (job.resultJson.merge_gate.passed ? 'success' : 'failure') as 'success' | 'failure',
      context: 'CodePulse Review Gate',
      description: `${job.resultJson.merge_gate.blockers_count} blocker(s), ${job.resultJson.merge_gate.high_count} high`
    };
    const published = await poller.publishReviewAndGate(
      cfg,
      { owner: repo.githubOwner, repo: repo.githubRepo, fullName: repo.name },
      prNumber,
      body.headSha || repo.lastIndexedSha || '',
      findings,
      receipt,
      gateStatus
    );
    return { ok: true, forge: forgeId, ...published };
  });

  app.post('/api/forges/contribute-pr', async (request, reply) => {
    const body = (request.body ?? {}) as {
      provider?: GitForgeId;
      owner?: string;
      repo?: string;
      project?: string;
      title?: string;
      description?: string;
      commitMessage?: string;
      filePath?: string;
      updatedContent?: string;
      sourceBranch?: string;
      targetBranch?: string;
    };
    const forgeId = (body.provider || 'github') as GitForgeId;
    if (!body.owner || !body.repo || !body.sourceBranch || !body.title || !body.filePath || body.updatedContent === undefined) {
      return reply.code(400).send({ error: 'provider, owner, repo, sourceBranch, title, filePath, and updatedContent are required.' });
    }
    try {
      const adapter = getForgeProvider(forgeId);
      const cfg = buildForgeConfigForProvider(forgeId);
      if (forgeId !== 'generic-git' && !cfg.token) {
        return reply.code(400).send({ error: `${forgeId} token is not configured in Settings.` });
      }
      const res = await adapter.createAutoFixPullRequest(
        cfg,
        { owner: body.owner, repo: body.repo, project: body.project },
        {
          title: body.title,
          description: body.description || 'Automated fix verified by CodePulse.',
          commitMessage: body.commitMessage || body.title,
          filePath: body.filePath,
          updatedContent: body.updatedContent,
          sourceBranch: body.sourceBranch,
          targetBranch: body.targetBranch || 'main'
        }
      );
      return { ok: true, forge: forgeId, ...res };
    } catch (err) {
      return reply.code(502).send({ error: maskSecrets((err as Error).message) });
    }
  });

  app.post('/api/webhooks/forge/:provider', async (request, reply) => {
    const { provider } = request.params as { provider: GitForgeId };
    const secretMap: Record<GitForgeId, string | undefined> = {
      github: process.env.GITHUB_WEBHOOK_SECRET,
      gitlab: process.env.GITLAB_WEBHOOK_SECRET,
      bitbucket: process.env.BITBUCKET_WEBHOOK_SECRET,
      'azure-devops': process.env.AZURE_DEVOPS_WEBHOOK_SECRET,
      gitea: process.env.GITEA_WEBHOOK_SECRET,
      'generic-git': undefined
    };
    const secret = secretMap[provider];
    if (!secret) {
      return reply.code(400).send({ error: `${provider} webhook secret not configured.` });
    }
    const rawPayload = (request as { rawBody?: string }).rawBody ?? JSON.stringify(request.body ?? {});
    const headers: Record<string, string | string[] | undefined> = {};
    for (const [k, v] of Object.entries(request.headers)) {
      headers[k.toLowerCase()] = v;
    }

    const adapter = getForgeProvider(provider);
    if (!adapter.verifyWebhookSignature(headers, rawPayload, secret)) {
      return reply.code(401).send({ error: `Invalid ${provider} webhook signature.` });
    }
    const event = adapter.parseWebhookEvent(headers, rawPayload);
    if (event && event.prNumber && !isServerClosing()) {
      trackBackgroundTask(
        handlePrEventTrigger(
          {
            type: 'pull_request',
            provider,
            owner: event.owner,
            repo: event.repo,
            prNumber: event.prNumber,
            headSha: event.headSha || '',
            baseRef: event.baseRef || 'main',
            headRef: event.headRef || 'HEAD',
            prTitle: `${event.repoFullName} #${event.prNumber}`
          },
          { source: 'webhook' }
        ).catch(() => undefined)
      );
    }
    return { ok: true, provider, parsed: Boolean(event), eventType: event?.eventType ?? null };
  });
}
