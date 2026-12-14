/**
 * Stateless $0 Cloudflare Worker GitHub App Bot Broker for CodePulse.
 *
 * Security & Privacy Properties:
 * 1. Zero Source Code Access: Accepts ONLY formatted PR summary/inline comment/check-run payloads.
 * 2. Zero Retention: No D1, KV, R2, or logs of request bodies.
 * 3. Strict Caller Authorization: Verifies the caller's `Authorization: Bearer <user_token>` has
 *    `push`, `maintain`, or `admin` permission on `owner/repo` before minting an installation token.
 * 4. Token Isolation: Mints short-lived GitHub App Installation Tokens (`ghs_...`) server-side via
 *    WebCrypto RS256 and NEVER returns `ghs_` in any response.
 */

export interface BotBrokerEnv {
  GITHUB_APP_ID: string;
  GITHUB_APP_PRIVATE_KEY: string;
  GITHUB_APP_SLUG?: string;
  GITHUB_API_BASE?: string;
}

export interface BrokerInlineComment {
  path: string;
  line: number;
  start_line?: number;
  side?: 'RIGHT' | 'LEFT';
  body: string;
}

export interface BrokerCheckRunInput {
  name?: string;
  conclusion: 'success' | 'action_required' | 'neutral';
  title: string;
  summary: string;
  annotations?: Array<{
    path: string;
    start_line: number;
    end_line: number;
    annotation_level: 'notice' | 'warning' | 'failure';
    title: string;
    message: string;
  }>;
}

export interface BrokerRequestPayload {
  action: 'publish_review' | 'reply_thread' | 'update_summary';
  owner: string;
  repo: string;
  prNumber: number;
  commitSha?: string;
  commentPolicy?: 'fresh_per_commit' | 'update_summary';
  mergeGatePassed?: boolean;
  summaryBody?: string;
  continuationBodies?: string[];
  inlineComments?: BrokerInlineComment[];
  checkRun?: BrokerCheckRunInput;
  commentId?: number;
  replyBody?: string;
}

const MAX_BODY_BYTES = 512_000;

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...CORS_HEADERS
    }
  });
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlEncodeUtf8(str: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(str));
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 128) return new Uint8Array([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function wrapDerTag(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = encodeDerLength(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

/**
 * Convert PKCS#1 (`BEGIN RSA PRIVATE KEY`) DER bytes into PKCS#8 (`PrivateKeyInfo`) DER bytes
 * so WebCrypto `crypto.subtle.importKey('pkcs8', ...)` accepts both standard GitHub `.pem` formats.
 */
export function pkcs1ToPkcs8Der(pkcs1Der: Uint8Array): Uint8Array {
  // version INTEGER 0
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
  const algId = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00
  ]);
  const privateKeyOctetString = wrapDerTag(0x04, pkcs1Der);
  const inner = new Uint8Array(version.length + algId.length + privateKeyOctetString.length);
  inner.set(version, 0);
  inner.set(algId, version.length);
  inner.set(privateKeyOctetString, version.length + algId.length);
  return wrapDerTag(0x30, inner);
}

export function pemToPkcs8Bytes(rawPem: string): Uint8Array {
  const normalized = rawPem.replace(/\\n/g, '\n').trim();
  const isPkcs1 = normalized.includes('BEGIN RSA PRIVATE KEY');
  const b64 = normalized
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!b64) {
    throw new Error('Invalid or empty GITHUB_APP_PRIVATE_KEY PEM');
  }
  const bin = atob(b64);
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    der[i] = bin.charCodeAt(i);
  }
  return isPkcs1 ? pkcs1ToPkcs8Der(der) : der;
}

/**
 * Sign a short-lived RS256 GitHub App JWT natively using WebCrypto (`crypto.subtle`).
 */
export async function signGitHubAppJwt(appId: string, privateKeyPem: string, nowSec = Math.floor(Date.now() / 1000)): Promise<string> {
  const pkcs8 = pemToPkcs8Bytes(privateKeyPem);
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8 as BufferSource,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const header = base64UrlEncodeUtf8(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64UrlEncodeUtf8(
    JSON.stringify({
      iat: nowSec - 60,
      exp: nowSec + 540,
      iss: String(appId).trim()
    })
  );
  const signingInput = `${header}.${payload}`;
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sigBuf))}`;
}

async function ghJsonRequest(
  fetchImpl: typeof fetch,
  url: string,
  token: string,
  init: RequestInit = {}
): Promise<{ status: number; ok: boolean; data: Record<string, unknown> | Array<Record<string, unknown>> }> {
  const res = await fetchImpl(url, {
    ...init,
    headers: {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'CodePulse-Bot-Broker/3.4.1',
      Authorization: `Bearer ${token}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...((init.headers as Record<string, string>) || {})
    }
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown> | Array<Record<string, unknown>>;
  return { status: res.status, ok: res.ok, data };
}

function isSafeSlug(s: unknown): s is string {
  return typeof s === 'string' && /^[A-Za-z0-9._-]{1,100}$/.test(s);
}

export async function handleBotBrokerRequest(
  request: Request,
  env: BotBrokerEnv,
  fetchImpl: typeof fetch = globalThis.fetch
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const botSlug = (env.GITHUB_APP_SLUG || 'codepulsebot').replace(/\[bot\]$/i, '');
  let apiBase = env.GITHUB_API_BASE || 'https://api.github.com';
  while (apiBase.endsWith('/')) apiBase = apiBase.slice(0, -1);

  if (request.method === 'GET' && url.pathname === '/health') {
    return jsonResponse({
      ok: true,
      service: 'codepulse-github-bot-broker',
      appSlug: botSlug,
      botSlug: `${botSlug}[bot]`
    });
  }

  if (request.method !== 'POST' || (url.pathname !== '/v1/pr-bot' && url.pathname !== '/publish')) {
    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  }

  if (!env.GITHUB_APP_ID || !env.GITHUB_APP_PRIVATE_KEY) {
    return jsonResponse({ ok: false, error: 'Broker missing GITHUB_APP_ID or GITHUB_APP_PRIVATE_KEY secret' }, 500);
  }

  const authHeader = request.headers.get('authorization') || '';
  const callerToken = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!callerToken || callerToken.length < 10) {
    return jsonResponse({ ok: false, errorCode: 'AUTH_REQUIRED', error: 'Missing caller GitHub Bearer token' }, 401);
  }

  const rawText = await request.text();
  if (rawText.length > MAX_BODY_BYTES) {
    return jsonResponse({ ok: false, errorCode: 'PAYLOAD_TOO_LARGE', error: 'Request exceeds 512KB limit' }, 413);
  }

  let payload: BrokerRequestPayload;
  try {
    payload = JSON.parse(rawText) as BrokerRequestPayload;
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
  }

  if (
    !isSafeSlug(payload.owner) ||
    !isSafeSlug(payload.repo) ||
    !Number.isInteger(payload.prNumber) ||
    payload.prNumber <= 0 ||
    !['publish_review', 'reply_thread', 'update_summary'].includes(payload.action)
  ) {
    return jsonResponse({ ok: false, error: 'Invalid owner, repo, prNumber, or action' }, 400);
  }

  const owner = payload.owner;
  const repo = payload.repo;
  const prNumber = payload.prNumber;

  // 1. Verify caller write/push/maintain/admin permission on owner/repo
  const repoCheck = await ghJsonRequest(
    fetchImpl,
    `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    callerToken
  );
  if (!repoCheck.ok || Array.isArray(repoCheck.data)) {
    return jsonResponse(
      {
        ok: false,
        errorCode: 'CALLER_REPO_ACCESS_DENIED',
        error: `Caller token cannot access ${owner}/${repo} (HTTP ${repoCheck.status}).`
      },
      repoCheck.status === 401 ? 401 : 403
    );
  }

  const perms = (repoCheck.data.permissions as Record<string, boolean> | undefined) ?? {};
  const canWrite = perms.push === true || perms.maintain === true || perms.admin === true;
  if (!canWrite) {
    return jsonResponse(
      {
        ok: false,
        errorCode: 'CALLER_WRITE_PERMISSION_REQUIRED',
        error: `Caller lacks push/maintain/admin permission on ${owner}/${repo}; bot relay denied.`
      },
      403
    );
  }

  // 2. Mint short-lived App JWT and resolve App installation on owner/repo
  let appJwt: string;
  try {
    appJwt = await signGitHubAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
  } catch (err) {
    return jsonResponse({ ok: false, error: `Failed to sign GitHub App JWT: ${(err as Error).message}` }, 500);
  }

  const instRes = await ghJsonRequest(
    fetchImpl,
    `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/installation`,
    appJwt
  );
  const installUrl = `https://github.com/apps/${botSlug}/installations/new`;
  if (!instRes.ok || Array.isArray(instRes.data) || typeof instRes.data.id !== 'number') {
    return jsonResponse(
      {
        ok: false,
        errorCode: 'INSTALL_APP_REQUIRED',
        installUrl,
        error: `GitHub App ${botSlug}[bot] is not installed on ${owner}/${repo}. Install it first: ${installUrl}`
      },
      428
    );
  }

  // 3. Exchange installation ID for scoped short-lived Installation Token (never returned to caller!)
  const tokRes = await ghJsonRequest(
    fetchImpl,
    `${apiBase}/app/installations/${instRes.data.id}/access_tokens`,
    appJwt,
    {
      method: 'POST',
      body: JSON.stringify({
        repositories: [repo],
        permissions: {
          pull_requests: 'write',
          issues: 'write',
          checks: 'write',
          statuses: 'write'
        }
      })
    }
  );
  const botToken = !Array.isArray(tokRes.data) && typeof tokRes.data.token === 'string' ? tokRes.data.token : '';
  if (!tokRes.ok || !botToken) {
    return jsonResponse({ ok: false, error: `Failed to mint installation token (HTTP ${tokRes.status})` }, 502);
  }

  // 4. Execute PR Bot action strictly as `<slug>[bot]`
  if (payload.action === 'reply_thread') {
    if (!payload.commentId || !payload.replyBody) {
      return jsonResponse({ ok: false, error: 'Missing commentId or replyBody for reply_thread' }, 400);
    }
    const replyRes = await ghJsonRequest(
      fetchImpl,
      `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/comments/${payload.commentId}/replies`,
      botToken,
      {
        method: 'POST',
        body: JSON.stringify({ body: String(payload.replyBody).slice(0, 65_000) })
      }
    );
    if (!replyRes.ok) {
      return jsonResponse({ ok: false, error: `Failed to post PR thread reply (HTTP ${replyRes.status})` }, 502);
    }
    return jsonResponse({
      ok: true,
      postedAs: `${botSlug}[bot]`,
      replyId: !Array.isArray(replyRes.data) ? replyRes.data.id : undefined
    });
  }

  // `update_summary` or `publish_review`
  let summaryCommentId = 0;
  const continuationCommentIds: number[] = [];
  const policy = payload.commentPolicy ?? 'update_summary';

  if (payload.summaryBody) {
    let existingComments: Array<Record<string, unknown>> = [];
    if (policy === 'update_summary') {
      const listRes = await ghJsonRequest(
        fetchImpl,
        `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments?per_page=100`,
        botToken
      );
      if (listRes.ok && Array.isArray(listRes.data)) {
        existingComments = listRes.data;
      }
    }

    const existingSummary = existingComments.find(
      (c) => typeof c.body === 'string' && c.body.includes('<!-- codepulse-summary -->')
    );
    if (existingSummary && typeof existingSummary.id === 'number') {
      const upd = await ghJsonRequest(
        fetchImpl,
        `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${existingSummary.id}`,
        botToken,
        { method: 'PATCH', body: JSON.stringify({ body: payload.summaryBody.slice(0, 65_000) }) }
      );
      if (upd.ok && !Array.isArray(upd.data) && typeof upd.data.id === 'number') {
        summaryCommentId = upd.data.id;
      }
    }
    if (!summaryCommentId) {
      const crt = await ghJsonRequest(
        fetchImpl,
        `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments`,
        botToken,
        { method: 'POST', body: JSON.stringify({ body: payload.summaryBody.slice(0, 65_000) }) }
      );
      if (crt.ok && !Array.isArray(crt.data) && typeof crt.data.id === 'number') {
        summaryCommentId = crt.data.id;
      }
    }

    const continuations = Array.isArray(payload.continuationBodies) ? payload.continuationBodies.slice(0, 8) : [];
    const activeContMarkers = new Set<string>();
    for (let i = 0; i < continuations.length; i++) {
      const contBody = String(continuations[i] || '').slice(0, 65_000);
      if (!contBody) continue;
      const marker = `<!-- codepulse-ledger-part-${i + 2} -->`;
      activeContMarkers.add(marker);
      const existingPart = existingComments.find((c) => typeof c.body === 'string' && c.body.includes(marker));
      if (existingPart && typeof existingPart.id === 'number') {
        const upd = await ghJsonRequest(
          fetchImpl,
          `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${existingPart.id}`,
          botToken,
          { method: 'PATCH', body: JSON.stringify({ body: contBody }) }
        );
        if (upd.ok && !Array.isArray(upd.data) && typeof upd.data.id === 'number') {
          continuationCommentIds.push(upd.data.id);
        }
      } else {
        const crt = await ghJsonRequest(
          fetchImpl,
          `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments`,
          botToken,
          { method: 'POST', body: JSON.stringify({ body: contBody }) }
        );
        if (crt.ok && !Array.isArray(crt.data) && typeof crt.data.id === 'number') {
          continuationCommentIds.push(crt.data.id);
        }
      }
    }

    // Collapse stale continuation comments left behind when later pushes shrink the ledger
    for (const stale of existingComments) {
      if (typeof stale.id !== 'number' || typeof stale.body !== 'string') continue;
      const match = stale.body.match(/<!-- codepulse-ledger-part-(\d+) -->/);
      if (!match) continue;
      if (activeContMarkers.has(match[0])) continue;
      await ghJsonRequest(
        fetchImpl,
        `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${stale.id}`,
        botToken,
        {
          method: 'PATCH',
          body: JSON.stringify({
            body: `${match[0]}\n> Superseded by a newer CodePulse review — all remaining items now fit in the main review comment.`
          })
        }
      );
    }
  }

  let postedInline = 0;
  if (payload.action === 'publish_review') {
    const inline = Array.isArray(payload.inlineComments) ? payload.inlineComments.slice(0, 35) : [];
    if (inline.length > 0 && payload.commitSha) {
      const desiredEvent = payload.mergeGatePassed ? 'COMMENT' : 'REQUEST_CHANGES';
      const buildComments = (includeStartLine: boolean) =>
        inline.map((c) => ({
          path: String(c.path),
          line: Number(c.line),
          ...(includeStartLine && c.start_line ? { start_line: Number(c.start_line) } : {}),
          side: c.side === 'LEFT' ? 'LEFT' : 'RIGHT',
          body: String(c.body).slice(0, 60_000)
        }));
      const reviewUrl = `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/reviews`;
      let revRes = await ghJsonRequest(fetchImpl, reviewUrl, botToken, {
        method: 'POST',
        body: JSON.stringify({
          commit_id: payload.commitSha,
          body: `CodePulse posted top ${inline.length} priority inline issue(s) on commit \`${payload.commitSha.slice(0, 7)}\`.`,
          event: desiredEvent,
          comments: buildComments(true)
        })
      });
      if (!revRes.ok && desiredEvent === 'REQUEST_CHANGES') {
        revRes = await ghJsonRequest(fetchImpl, reviewUrl, botToken, {
          method: 'POST',
          body: JSON.stringify({
            commit_id: payload.commitSha,
            body: `CodePulse posted top ${inline.length} priority inline issue(s) on commit \`${payload.commitSha.slice(0, 7)}\`.`,
            event: 'COMMENT',
            comments: buildComments(true)
          })
        });
      }
      if (!revRes.ok && revRes.status === 422) {
        revRes = await ghJsonRequest(fetchImpl, reviewUrl, botToken, {
          method: 'POST',
          body: JSON.stringify({
            commit_id: payload.commitSha,
            body: `CodePulse posted top ${inline.length} priority inline issue(s) on commit \`${payload.commitSha.slice(0, 7)}\`.`,
            event: 'COMMENT',
            comments: buildComments(false)
          })
        });
      }
      if (revRes.ok) {
        postedInline = inline.length;
      } else if (revRes.status === 422) {
        for (const c of buildComments(false)) {
          const singleRes = await ghJsonRequest(
            fetchImpl,
            `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/comments`,
            botToken,
            {
              method: 'POST',
              body: JSON.stringify({
                commit_id: payload.commitSha,
                path: c.path,
                line: c.line,
                side: c.side,
                body: c.body
              })
            }
          );
          if (singleRes.ok) postedInline += 1;
        }
      }
    }

    if (payload.checkRun && payload.commitSha) {
      const checkRes = await ghJsonRequest(
        fetchImpl,
        `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/check-runs`,
        botToken,
        {
          method: 'POST',
          body: JSON.stringify({
            name: payload.checkRun.name || 'CodePulse Review Gate',
            head_sha: payload.commitSha,
            status: 'completed',
            conclusion: payload.checkRun.conclusion,
            output: {
              title: String(payload.checkRun.title || 'CodePulse Review').slice(0, 240),
              summary: String(payload.checkRun.summary || '').slice(0, 65_000),
              annotations: (payload.checkRun.annotations || []).slice(0, 50)
            }
          })
        }
      );
      if (!checkRes.ok) {
        await ghJsonRequest(
          fetchImpl,
          `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/statuses/${payload.commitSha}`,
          botToken,
          {
            method: 'POST',
            body: JSON.stringify({
              state: payload.checkRun.conclusion === 'success' ? 'success' : 'failure',
              context: 'CodePulse Review Gate',
              description: String(payload.checkRun.title || 'CodePulse Review').slice(0, 140)
            })
          }
        );
      }
    }
  }

  return jsonResponse({
    ok: true,
    postedAs: `${botSlug}[bot]`,
    summaryCommentId,
    continuationCommentIds,
    postedInline
  });
}

export default {
  async fetch(request: Request, env: BotBrokerEnv): Promise<Response> {
    return handleBotBrokerRequest(request, env);
  }
};
