import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { writeFileAtomic } from '@codepulse-oss/core';

export interface GitHubAppManifestOptions {
  appName?: string;
  baseUrl: string;
  webhookUrl?: string;
  org?: string;
}

export interface GitHubAppCredentials {
  appId: string;
  slug?: string;
  webhookSecret: string;
  privateKey: string;
  htmlUrl?: string;
}

/**
 * Build the official GitHub App Manifest payload requesting minimal permissions
 * (`pull_requests: write`, `checks: write`, `contents: read`, `issues: write`, `metadata: read`)
 * and PR/comment webhook events.
 */
export function buildGitHubAppManifest(options: GitHubAppManifestOptions): Record<string, unknown> {
  const baseUrl = options.baseUrl.replace(/\/$/, '');
  const webhookUrl = options.webhookUrl ?? `${baseUrl}/api/webhooks/github`;

  return {
    name: options.appName ?? `CodePulse Bot (${crypto.randomBytes(2).toString('hex')})`,
    url: 'https://github.com/codepulse-oss/CodePulse',
    hook_attributes: {
      url: webhookUrl,
      active: true
    },
    redirect_url: `${baseUrl}/api/github/app-callback`,
    callback_urls: [`${baseUrl}/api/github/app-callback`],
    public: false,
    default_events: ['pull_request', 'issue_comment', 'pull_request_review_comment'],
    default_permissions: {
      pull_requests: 'write',
      checks: 'write',
      contents: 'read',
      issues: 'write',
      metadata: 'read'
    }
  };
}

/**
 * Build an auto-submitting HTML page that redirects the user cleanly to
 * `https://github.com/settings/apps/new` with the JSON manifest payload.
 */
export function renderGitHubManifestRedirectHtml(options: GitHubAppManifestOptions): string {
  const manifestJson = JSON.stringify(buildGitHubAppManifest(options));
  const actionUrl = options.org
    ? `https://github.com/organizations/${encodeURIComponent(options.org)}/settings/apps/new`
    : 'https://github.com/settings/apps/new';
  const escapedJson = manifestJson
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Connect CodePulse GitHub App</title></head>
<body style="background:#0b0f17;color:#e6edf7;font-family:system-ui,sans-serif;padding:40px;">
  <h2>Redirecting to GitHub App Manifest Setup...</h2>
  <form id="manifestForm" method="post" action="${actionUrl}">
    <input type="hidden" name="manifest" value="${escapedJson}" />
    <button type="submit" style="padding:10px 18px;background:#3b82f6;color:#fff;border:0;border-radius:6px;cursor:pointer;">
      Create CodePulse GitHub App
    </button>
  </form>
  <script>document.getElementById('manifestForm').submit();</script>
</body>
</html>`;
}

/**
 * Exchange the temporary `code` from GitHub App Manifest callback for permanent
 * App ID, Webhook Secret, and PEM Private Key.
 */
export async function exchangeGitHubAppManifestCode(
  code: string,
  fetchImpl: typeof fetch = globalThis.fetch
): Promise<GitHubAppCredentials> {
  const res = await fetchImpl(
    `https://api.github.com/app-manifests/${encodeURIComponent(code)}/conversions`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/vnd.github+json',
        'User-Agent': 'CodePulse-App-Setup'
      }
    }
  );
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`GitHub App Manifest exchange failed (${res.status}): ${errText.slice(0, 300)}`);
  }

  const data = (await res.json()) as {
    id: number;
    slug?: string;
    webhook_secret?: string;
    pem?: string;
    html_url?: string;
  };
  if (!data.id || !data.pem) {
    throw new Error('GitHub App Manifest response missing App ID or PEM private key.');
  }

  return {
    appId: String(data.id),
    slug: data.slug,
    webhookSecret: data.webhook_secret ?? '',
    privateKey: data.pem,
    htmlUrl: data.html_url
  };
}

/**
 * Persist exchanged GitHub App credentials locally in `.env` ONLY (never SQLite or git).
 */
export async function persistGitHubAppCredentialsToEnv(
  envFilePath: string,
  creds: GitHubAppCredentials
): Promise<void> {
  const absPath = path.resolve(envFilePath);
  const existing = await fs.readFile(absPath, 'utf8').catch(() => '');
  const escapedPem = creds.privateKey.replace(/\r?\n/g, '\\n');

  const updates: Record<string, string> = {
    GITHUB_APP_ID: creds.appId,
    GITHUB_WEBHOOK_SECRET: creds.webhookSecret,
    GITHUB_APP_PRIVATE_KEY: `"${escapedPem}"`
  };

  const lines = existing ? existing.split(/\r?\n/) : [];
  const seen = new Set<string>();
  const outLines = lines.map((line) => {
    const m = /^([A-Za-z0-9_]+)\s*=/.exec(line);
    if (m && m[1] && m[1] in updates) {
      seen.add(m[1]);
      return `${m[1]}=${updates[m[1]]}`;
    }
    return line;
  });

  for (const [k, v] of Object.entries(updates)) {
    if (!seen.has(k)) {
      outLines.push(`${k}=${v}`);
    }
  }

  // Also keep process.env live for the running server
  process.env.GITHUB_APP_ID = creds.appId;
  process.env.GITHUB_WEBHOOK_SECRET = creds.webhookSecret;
  process.env.GITHUB_APP_PRIVATE_KEY = creds.privateKey;

  await writeFileAtomic(absPath, outLines.filter((l, idx, arr) => idx < arr.length - 1 || l !== '').join('\n') + '\n', path.dirname(absPath));
}

/**
 * Strict timing-safe HMAC-SHA256 verification for GitHub `X-Hub-Signature-256`.
 */
export function verifyGitHubWebhookSignature(
  secret: string,
  rawPayload: string | Buffer,
  signatureHeader: string | undefined
): boolean {
  if (!secret || !signatureHeader || !signatureHeader.startsWith('sha256=')) {
    return false;
  }
  const expected =
    'sha256=' + crypto.createHmac('sha256', secret).update(rawPayload).digest('hex');
  const actualBuf = Buffer.from(signatureHeader, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}
