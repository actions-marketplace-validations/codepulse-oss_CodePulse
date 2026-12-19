import { App } from '@octokit/app';
import { Octokit } from '@octokit/rest';
import { commandExists, runCommand } from '@codepulse-oss/core';

export type GitHubCommentAuthKind =
  | 'github_app'
  | 'bot_broker'
  | 'oauth_user'
  | 'pat'
  | 'gh_cli'
  | 'none';

export interface GitHubCommentIdentityInfo {
  githubAuthMode: GitHubCommentAuthKind;
  githubBotSlug: string;
  postsAsLabel: string;
  isBotIdentity: boolean;
  botBrokerConfigured: boolean;
}

export async function describeGitHubCommentIdentity(opts: {
  appSlug?: string;
  botBrokerUrl?: string;
  airGapMode?: boolean;
} = {}): Promise<GitHubCommentIdentityInfo> {
  const slug = (opts.appSlug || process.env.GITHUB_APP_SLUG || 'codepulsebot').replace(/\[bot\]$/i, '');
  const brokerUrl = (opts.botBrokerUrl ?? process.env.CODEPULSE_BOT_BROKER_URL ?? '').trim();
  const brokerAllowed = Boolean(brokerUrl) && !opts.airGapMode && process.env.CODEPULSE_AIR_GAP !== 'true';
  const auth = await resolveGitHubAuth();

  if (auth?.mode === 'github_app') {
    return {
      githubAuthMode: 'github_app',
      githubBotSlug: slug,
      postsAsLabel: `${slug}[bot]`,
      isBotIdentity: true,
      botBrokerConfigured: brokerAllowed
    };
  }

  if (brokerAllowed && auth?.token) {
    return {
      githubAuthMode: 'bot_broker',
      githubBotSlug: slug,
      postsAsLabel: `${slug}[bot] (via Bot Relay)`,
      isBotIdentity: true,
      botBrokerConfigured: true
    };
  }

  if (auth?.mode === 'pat' && auth.token) {
    const isOauthUser = auth.token.startsWith('ghu_') || auth.token.startsWith('gho_');
    return {
      githubAuthMode: isOauthUser ? 'oauth_user' : 'pat',
      githubBotSlug: slug,
      postsAsLabel: isOauthUser ? 'Your GitHub Account (via OAuth)' : 'Your GitHub Account (PAT)',
      isBotIdentity: false,
      botBrokerConfigured: brokerAllowed
    };
  }

  if (auth?.mode === 'gh_cli') {
    return {
      githubAuthMode: 'gh_cli',
      githubBotSlug: slug,
      postsAsLabel: 'Your GitHub Account (gh CLI)',
      isBotIdentity: false,
      botBrokerConfigured: brokerAllowed
    };
  }

  return {
    githubAuthMode: 'none',
    githubBotSlug: slug,
    postsAsLabel: 'Not signed in',
    isBotIdentity: false,
    botBrokerConfigured: brokerAllowed
  };
}

export interface GitHubAuthConfig {
  mode: 'pat' | 'github_app' | 'gh_cli';
  token?: string;
  appId?: string;
  privateKey?: string;
  installationId?: number;
}

const INSTALLATION_CACHE_TTL_MS = 10 * 60 * 1000;
const installationIdCache = new Map<string, { installationId: number; expiresAt: number }>();

/**
 * Resolve & TTL-cache the GitHub App installation ID for a target `owner/repo`.
 * Returns `undefined` if the App is not installed on that repository.
 */
export async function resolveGitHubAppInstallationId(opts: {
  appId: string;
  privateKey: string;
  owner: string;
  repo: string;
}): Promise<number | undefined> {
  const key = `${opts.appId}:${opts.owner.toLowerCase()}/${opts.repo.toLowerCase()}`;
  const now = Date.now();
  const cached = installationIdCache.get(key);
  if (cached && cached.expiresAt > now) {
    return cached.installationId;
  }

  try {
    const app = new App({
      appId: opts.appId,
      privateKey: opts.privateKey.replace(/\\n/g, '\n')
    });
    const res = await app.octokit.request('GET /repos/{owner}/{repo}/installation', {
      owner: opts.owner,
      repo: opts.repo
    });
    const instId = (res.data as { id?: number } | undefined)?.id;
    if (typeof instId === 'number' && instId > 0) {
      if (installationIdCache.size > 500) installationIdCache.clear();
      installationIdCache.set(key, { installationId: instId, expiresAt: now + INSTALLATION_CACHE_TTL_MS });
      return instId;
    }
  } catch {
    // 404 or permissions error: App is not installed on this repo
  }
  return undefined;
}

/**
 * Clear the GitHub App installation ID cache (intended for tests or after installation updates).
 */
export function clearGitHubAppInstallationCache(): void {
  installationIdCache.clear();
}

/**
 * Turn opaque GitHub API errors (especially HTTP 403 `Resource not accessible by integration`)
 * into clear, actionable guidance for installing the `[bot]` App or checking PAT scopes.
 */
export function formatGitHubAuthErrorGuidance(
  err: unknown,
  ctx?: { owner?: string; repo?: string; appSlug?: string }
): string {
  const raw = err instanceof Error ? err.message : String(err);
  const status = (err as { status?: number } | null)?.status;
  const repoSlug = ctx?.owner && ctx?.repo ? `${ctx.owner}/${ctx.repo}` : 'this repository';
  const appSlug = ctx?.appSlug || process.env.GITHUB_APP_SLUG || 'codepulsebot';
  if (
    status === 403 ||
    /Resource not accessible by integration/i.test(raw) ||
    /HttpError:\s*403/i.test(raw)
  ) {
    return `GitHub 403 (${raw}). CodePulse's GitHub App or token lacks write access to ${repoSlug}. Install https://github.com/apps/${appSlug}/installations/new on ${repoSlug} (with Pull requests: Write & Checks: Write), or connect a Personal Access Token / gh CLI with 'repo' scope in Connect GitHub.`;
  }
  return raw;
}

const GH_CLI_TOKEN_TTL_MS = 60_000;
let ghCliTokenCache: { token: string; cachedAt: number } | null = null;

export function clearGitHubAuthCache(): void {
  ghCliTokenCache = null;
}

/**
 * Resolve GitHub authentication from explicit config, environment variables,
 * or the local `gh` CLI (`gh auth token`) for zero-config Windows desktop usage.
 */
export async function resolveGitHubAuth(
  overrides: Partial<GitHubAuthConfig> & { preferUserAuth?: boolean } = {}
): Promise<GitHubAuthConfig | null> {
  const appId = overrides.appId ?? process.env.GITHUB_APP_ID;
  const privateKey = overrides.privateKey ?? process.env.GITHUB_APP_PRIVATE_KEY;

  if (!overrides.preferUserAuth && appId && privateKey) {
    return {
      mode: 'github_app',
      appId,
      privateKey: privateKey.replace(/\\n/g, '\n'),
      installationId: overrides.installationId
    };
  }

  const pat = overrides.token ?? process.env.GITHUB_TOKEN;
  if (pat && pat.trim().length > 0) {
    return { mode: 'pat', token: pat.trim() };
  }

  // Fallback to GitHub CLI (`gh auth token`) on local dev machines with a 60s TTL cache
  if (process.env.CODEPULSE_DISABLE_GH_CLI === '1') {
    return null;
  }
  const now = Date.now();
  if (ghCliTokenCache && now - ghCliTokenCache.cachedAt < GH_CLI_TOKEN_TTL_MS) {
    return { mode: 'gh_cli', token: ghCliTokenCache.token };
  }
  if (await commandExists('gh')) {
    try {
      const res = await runCommand('gh', ['auth', 'token'], { timeoutMs: 5000 });
      if (res.exitCode === 0 && res.stdout.trim().length > 0) {
        const token = res.stdout.trim();
        ghCliTokenCache = { token, cachedAt: Date.now() };
        return { mode: 'gh_cli', token };
      }
    } catch {
      // ignore
    }
  }

  return null;
}

/**
 * Create an authenticated Octokit client for either PAT/gh-CLI or GitHub App installation.
 */
export async function createOctokitClient(
  auth: GitHubAuthConfig,
  repoTarget?: { owner?: string; repo?: string }
): Promise<Octokit> {
  if (auth.mode === 'github_app' && auth.appId && auth.privateKey) {
    let installationId = auth.installationId;
    if (!installationId && repoTarget?.owner && repoTarget?.repo) {
      installationId = await resolveGitHubAppInstallationId({
        appId: auth.appId,
        privateKey: auth.privateKey,
        owner: repoTarget.owner,
        repo: repoTarget.repo
      });
    }
    if (!installationId) {
      throw new Error(
        `GitHub App is not installed on ${repoTarget?.owner && repoTarget?.repo ? `${repoTarget.owner}/${repoTarget.repo}` : 'this repository'}.`
      );
    }
    const app = new App({
      appId: auth.appId,
      privateKey: auth.privateKey
    });
    const instOctokit = await app.getInstallationOctokit(installationId);
    return instOctokit as unknown as Octokit;
  }

  if (!auth.token) {
    throw new Error('No GitHub token or GitHub App installation credentials available.');
  }

  return new Octokit({ auth: auth.token });
}

/**
 * Resolve an Octokit client + git clone token for a target repository, preferring
 * the GitHub `[bot]` App installation when installed and cleanly falling back to user PAT / `gh auth token`.
 */
export async function createRepoOctokitClient(opts: {
  installationId?: number;
  owner?: string;
  repo?: string;
  preferUserAuth?: boolean;
  overrides?: Partial<GitHubAuthConfig>;
} = {}): Promise<{ octokit: Octokit; token?: string; authMode: GitHubAuthConfig['mode'] } | null> {
  const auth = await resolveGitHubAuth({
    ...(opts.overrides ?? {}),
    installationId: opts.installationId ?? opts.overrides?.installationId,
    preferUserAuth: opts.preferUserAuth
  });
  if (!auth) return null;

  if (auth.mode === 'github_app') {
    try {
      const octokit = await createOctokitClient(auth, { owner: opts.owner, repo: opts.repo });
      let instToken: string | undefined;
      try {
        const authFn = (octokit as unknown as { auth?: (opts: { type: string }) => Promise<{ token?: string }> }).auth;
        if (typeof authFn === 'function') {
          const tokRes = await authFn({ type: 'installation' });
          if (tokRes?.token) instToken = tokRes.token;
        }
      } catch {
        // non-fatal; PR operations work directly via instOctokit
      }
      return { octokit, token: instToken ?? process.env.GITHUB_TOKEN, authMode: 'github_app' };
    } catch {
      // GitHub App not installed on this owner/repo or lacks installationId — fall back cleanly to PAT / gh CLI
      const userAuth = await resolveGitHubAuth({ ...(opts.overrides ?? {}), preferUserAuth: true });
      if (!userAuth) return null;
      try {
        return { octokit: await createOctokitClient(userAuth), token: userAuth.token, authMode: userAuth.mode };
      } catch {
        return null;
      }
    }
  }

  try {
    return { octokit: await createOctokitClient(auth), token: auth.token, authMode: auth.mode };
  } catch {
    return null;
  }
}
