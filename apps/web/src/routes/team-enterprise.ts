import type { FastifyInstance } from 'fastify';
import {
  defaultEntitlements,
  getModelDownloadStatus,
  importAirGapBundle,
  isStrictOfflineMode,
  pauseModelDownload,
  prewarmDefaultEmbeddingsModel,
  DEFAULT_LOCAL_EMBEDDING_MODEL
} from '@codepulse-oss/core';
import { assertRbacOrReply, resolveRequestPrincipal } from '../middleware/auth-rbac.js';
import { dispatchTeamScanAlerts, type AlertChannelConfig } from '../notifications/alert-notifiers.js';
import type { WebServerContext } from './context.js';

export function registerTeamEnterpriseRoutes(app: FastifyInstance, ctx: WebServerContext): void {
  const { db, options } = ctx;

  // Startup license check from env if provided
  if (process.env.CODEPULSE_LICENSE_KEY?.trim()) {
    void defaultEntitlements.applyLicenseToken(process.env.CODEPULSE_LICENSE_KEY).catch(() => undefined);
  }

  app.get('/api/license', async () => {
    const entitlement = defaultEntitlements.getContext();
    return {
      edition: entitlement.edition,
      licenseKeyPresent: entitlement.licenseKeyPresent,
      orgId: entitlement.orgId ?? null,
      seats: entitlement.seats ?? null,
      expiresAt: entitlement.expiresAt ?? null,
      licenseError: entitlement.licenseError ?? null,
      enabledEnterpriseCapabilities: Array.from(entitlement.enabledEnterpriseCapabilities)
    };
  });

  app.post('/api/license', async (request, reply) => {
    const principal = await resolveRequestPrincipal(request, db);
    if (!assertRbacOrReply(principal, 'manage_license', reply)) return;
    const body = (request.body ?? {}) as { licenseKey?: string; publicKeyPem?: string };
    const token = (body.licenseKey ?? '').trim();
    if (!token) {
      defaultEntitlements.resetToCommunity();
      db.setSetting('enterprise.licenseKey', '');
      return { valid: true, edition: 'community-agpl', enabledEnterpriseCapabilities: [] };
    }
    const verified = await defaultEntitlements.applyLicenseToken(token, body.publicKeyPem);
    if (!verified.valid) {
      return reply.code(400).send({ error: verified.error || 'Invalid or expired Ed25519 license key.', valid: false });
    }
    db.setSetting('enterprise.licenseKey', token);
    return {
      valid: true,
      edition: 'commercial-enterprise',
      orgId: verified.orgId ?? null,
      seats: verified.seats ?? null,
      expiresAt: verified.expiresAt ?? null,
      enabledEnterpriseCapabilities: verified.capabilities
    };
  });

  app.get('/api/team/override-log', async (request, reply) => {
    const principal = await resolveRequestPrincipal(request, db);
    if (!assertRbacOrReply(principal, 'view', reply)) return;
    const q = (request.query ?? {}) as { repoId?: string; limit?: string };
    const limit = Math.max(1, Math.min(200, Number(q.limit ?? 50) || 50));
    return {
      entries: db.listPolicyOverrideAuditLog(limit, q.repoId || null),
      integrity: db.verifyOverrideAuditLogIntegrity()
    };
  });

  app.post('/api/team/override-log', async (request, reply) => {
    const principal = await resolveRequestPrincipal(request, db);
    if (!assertRbacOrReply(principal, 'waive_policy', reply)) return;
    const body = (request.body ?? {}) as {
      repoId?: string;
      jobId?: string;
      findingId?: string;
      ruleId?: string;
      reason?: string;
    };
    if (!body.reason?.trim()) {
      return reply.code(400).send({ error: 'Override reason is required.' });
    }
    const rec = db.recordPolicyOverride({
      repoId: body.repoId ?? null,
      jobId: body.jobId ?? null,
      findingId: body.findingId ?? null,
      actor: principal.subject,
      actorRole: principal.roles[0] ?? 'admin',
      ruleId: body.ruleId ?? 'MERGE_GATE',
      reason: body.reason
    });
    return { entry: rec, integrity: db.verifyOverrideAuditLogIntegrity() };
  });

  app.get('/api/alerts/config', async () => {
    const channels = db.getSetting<AlertChannelConfig[]>('team.alertChannels', []) ?? [];
    return {
      channels: channels.map((c) => ({ ...c, secret: c.secret ? '***' : undefined }))
    };
  });

  app.post('/api/alerts/config', async (request, reply) => {
    const principal = await resolveRequestPrincipal(request, db);
    if (!assertRbacOrReply(principal, 'manage_license', reply)) return;
    const body = (request.body ?? {}) as { channels?: AlertChannelConfig[] };
    const next = Array.isArray(body.channels) ? body.channels.slice(0, 12) : [];
    db.setSetting('team.alertChannels', next);
    return { ok: true, count: next.length };
  });

  app.post('/api/alerts/test', async (request) => {
    const channels = db.getSetting<AlertChannelConfig[]>('team.alertChannels', []) ?? [];
    const body = (request.body ?? {}) as { repoName?: string };
    const airGap = isStrictOfflineMode(db.getSetting<boolean>('network.airGapMode', false) === true);
    const results = await dispatchTeamScanAlerts({
      channels,
      airGapMode: airGap,
      fetchImpl: options.fetchImpl,
      event: {
        repoName: body.repoName || 'CodePulse Test',
        jobId: 'test-alert',
        verdict: 'needs-attention',
        blockersCount: 1,
        highCount: 0,
        summary: 'Sample verification alert from CodePulse Team Cockpit.'
      }
    });
    return { results };
  });

  // Air-Gap Bundle Importer + Embeddings Pre-Warmer (`B12`)
  app.post('/api/airgap/import', async (request, reply) => {
    const body = (request.body ?? {}) as { zipBase64?: string };
    if (!body.zipBase64?.trim()) {
      return reply.code(400).send({ error: 'zipBase64 payload is required.' });
    }
    try {
      const zipBytes = new Uint8Array(Buffer.from(body.zipBase64, 'base64'));
      const result = await importAirGapBundle(zipBytes);
      return { ok: true, ...result };
    } catch (err) {
      return reply.code(400).send({ error: (err as Error).message });
    }
  });

  app.get('/api/models/status', async (request) => {
    const q = (request.query ?? {}) as { modelId?: string };
    const modelId = q.modelId?.trim() || DEFAULT_LOCAL_EMBEDDING_MODEL;
    const airGap = isStrictOfflineMode(db.getSetting<boolean>('network.airGapMode', false) === true);
    return {
      airGapMode: airGap,
      status: getModelDownloadStatus(modelId) ?? {
        modelId,
        filePath: '',
        status: 'idle',
        downloadedBytes: 0,
        totalBytes: 0,
        percent: 0
      }
    };
  });

  app.post('/api/models/prewarm', async () => {
    const airGap = isStrictOfflineMode(db.getSetting<boolean>('network.airGapMode', false) === true);
    const result = await prewarmDefaultEmbeddingsModel({ airGapMode: airGap, fetchImpl: options.fetchImpl });
    return { ok: result.status === 'completed', result };
  });

  app.post('/api/models/pause', async (request) => {
    const body = (request.body ?? {}) as { modelId?: string };
    const modelId = body.modelId?.trim() || DEFAULT_LOCAL_EMBEDDING_MODEL;
    return { paused: pauseModelDownload(modelId), modelId };
  });
}
