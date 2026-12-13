import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  defaultEntitlements,
  hasTeamRbacPermission,
  OidcJwtAuthAdapter,
  type AuthPrincipal,
  type CodePulseDatabase,
  type TeamRbacAction
} from '@codepulse-oss/core';
import { verifyAuthToken } from '../routes/context.js';

export const LOOPBACK_BIND_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
export const LOOPBACK_ORIGIN_NAMES = new Set(['127.0.0.1', 'localhost', '::1']);

export function extractHostname(rawHost: string): string {
  const clean = rawHost.trim().toLowerCase();
  if (clean.startsWith('[')) {
    const end = clean.indexOf(']');
    return end > 0 ? clean.slice(1, end) : clean.replace(/^\[|\]$/g, '');
  }
  const colon = clean.lastIndexOf(':');
  if (colon > 0 && clean.indexOf(':') === colon) {
    return clean.slice(0, colon);
  }
  return clean;
}

export async function resolveRequestPrincipal(
  request: FastifyRequest,
  db: CodePulseDatabase
): Promise<AuthPrincipal> {
  const ssoEnabled = defaultEntitlements.isAllowed('enterprise_sso_saml');
  const oidcPub = db.getSetting<string>('team.oidcPublicKeyPem', '') || process.env.CODEPULSE_OIDC_PUBLIC_KEY || '';
  if (ssoEnabled && oidcPub.trim()) {
    const adapter = new OidcJwtAuthAdapter({
      publicKeyPem: oidcPub.trim(),
      issuer: db.getSetting<string>('team.oidcIssuer', process.env.CODEPULSE_OIDC_ISSUER || '') || undefined
    });
    const principal = await adapter.authenticate(request.headers.authorization);
    if (principal) return principal;
  }

  // Solo / Community core mode defaults cleanly to local admin operator
  const roleHdr = ssoEnabled ? String(request.headers['x-codepulse-role'] ?? '').trim().toLowerCase() : '';
  const actorHdr = String(request.headers['x-codepulse-actor'] ?? '').trim();
  if (ssoEnabled && roleHdr) {
    return {
      subject: actorHdr || 'sso-operator',
      roles: [roleHdr]
    };
  }
  return { subject: actorHdr || 'local-user', roles: ['admin'] };
}

export function assertRbacOrReply(
  principal: AuthPrincipal,
  action: TeamRbacAction,
  reply: FastifyReply
): boolean {
  if (!defaultEntitlements.isAllowed('enterprise_scim_rbac')) {
    return true;
  }
  if (hasTeamRbacPermission(principal.roles, action)) {
    return true;
  }
  void reply.code(403).send({
    errorCode: 'TEAM_RBAC_FORBIDDEN',
    error: `Role(s) [${principal.roles.join(', ')}] lack permission "${action}".`
  });
  return false;
}

export function registerSecurityMiddleware(
  app: FastifyInstance,
  options: { host: string; authToken?: string; db: CodePulseDatabase }
): { isLoopbackServer: boolean } {
  const isLoopbackServer = LOOPBACK_BIND_HOSTS.has(options.host.toLowerCase());

  app.addHook('onRequest', async (request, reply) => {
    (request as unknown as { __cpStartMs?: number }).__cpStartMs = performance.now();
    const rawPath = request.url.split('?')[0] ?? request.url;
    const isWebhook = rawPath === '/api/webhooks/github' || rawPath.startsWith('/api/webhooks/forge/');

    if (isLoopbackServer) {
      const hostHdr = request.headers.host;
      if (hostHdr) {
        const hostName = extractHostname(hostHdr);
        if (!LOOPBACK_ORIGIN_NAMES.has(hostName)) {
          return reply.code(403).send({
            errorCode: 'DNS_REBINDING_BLOCKED',
            error: `Rejected non-loopback Host header "${hostName}" on loopback server.`
          });
        }
      }

      const method = request.method.toUpperCase();
      const isMutatingOrInteractive =
        method === 'POST' ||
        method === 'PUT' ||
        method === 'PATCH' ||
        method === 'DELETE' ||
        rawPath === '/mcp' ||
        rawPath.startsWith('/mcp/') ||
        rawPath === '/ws';
      const originHdr = request.headers.origin;
      if (isMutatingOrInteractive && !isWebhook && originHdr !== undefined) {
        if (originHdr === 'null' || !originHdr.trim()) {
          return reply.code(403).send({ errorCode: 'CSRF_ORIGIN_BLOCKED', error: 'Null Origin rejected.' });
        }
        try {
          const originHostname = new URL(originHdr).hostname.toLowerCase().replace(/^\[|\]$/g, '');
          if (!LOOPBACK_ORIGIN_NAMES.has(originHostname)) {
            return reply.code(403).send({
              errorCode: 'CSRF_ORIGIN_BLOCKED',
              error: `Cross-origin request from "${originHostname}" rejected.`
            });
          }
        } catch {
          return reply.code(403).send({ errorCode: 'CSRF_ORIGIN_BLOCKED', error: 'Malformed Origin header rejected.' });
        }
      }
    }

    if (!options.authToken) return;
    const isProtected =
      rawPath.startsWith('/api/') || rawPath === '/mcp' || rawPath.startsWith('/mcp/') || rawPath === '/ws';
    if (!isProtected || rawPath === '/api/health' || isWebhook) return;
    const bearer = (request.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim();
    const candidate = bearer || ((request.query as { token?: string } | undefined)?.token ?? '');
    if (!verifyAuthToken(candidate, options.authToken)) {
      return reply
        .code(401)
        .send({ errorCode: 'CODEPULSE_AUTH_REQUIRED', error: 'Unauthorized: invalid or missing CODEPULSE_AUTH_TOKEN' });
    }
  });

  return { isLoopbackServer };
}
