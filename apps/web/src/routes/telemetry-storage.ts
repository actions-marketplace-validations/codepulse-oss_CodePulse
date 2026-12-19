import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { FastifyInstance } from 'fastify';
import {
  getFlightRecorder,
  isInsideFsDir,
  isSameFsPath
} from '@codepulse-oss/core';
import type { WebServerContext } from './context.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function extractHostName(rawHost: string): string {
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

function assertSameOriginIfPresent(origin?: string, hostHeader?: string): boolean {
  if (hostHeader && !LOOPBACK_HOSTS.has(extractHostName(hostHeader))) {
    return false;
  }
  if (origin === undefined) return true;
  if (!origin.trim() || origin.trim().toLowerCase() === 'null') return false;
  try {
    const parsed = new URL(origin);
    const originHostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!LOOPBACK_HOSTS.has(originHostname)) return false;
    if (hostHeader && parsed.host.toLowerCase() !== hostHeader.toLowerCase()) return false;
    return true;
  } catch {
    return false;
  }
}

export function registerTelemetryAndStorageRoutes(app: FastifyInstance, ctx: WebServerContext): void {
  const { db, queue, options, appVer, reposCacheRoot, resolveActiveAiConfig, refreshPoller, stopAllRepoAutomation } = ctx;

  app.get('/api/telemetry/preview', async () => {
    return {
      stats: queue.telemetry.getLocalStats(),
      samplePayload: queue.telemetry.buildSanitizedPayload({
        eventType: 'app_heartbeat',
        appVersion: appVer
      })
    };
  });

  app.post('/api/telemetry/flush', async () => {
    return queue.telemetry.recordAndFlush({
      eventType: 'app_heartbeat',
      appVersion: appVer
    });
  });

  app.get('/api/telemetry/health-check', async () => {
    return queue.telemetry.checkEndpointHealth();
  });

  app.post('/api/telemetry/client-error', async (request, reply) => {
    const body = (request.body ?? {}) as { component?: string; message?: string; errorCode?: string };
    const message = String(body.message || '').trim().slice(0, 500);
    if (!message) {
      return reply.code(400).send({ error: 'message is required' });
    }
    const component = String(body.component || 'web-ui').slice(0, 32);
    const errorCode = body.errorCode ? String(body.errorCode).slice(0, 64) : undefined;
    getFlightRecorder().record({
      level: 'error',
      source: 'ui',
      event: errorCode || 'CLIENT_ERROR',
      message: `[${component}] ${message}`
    });
    const res = await queue.telemetry.reportSanitizedCrash({
      component,
      error: new Error(message),
      appVersion: appVer,
      errorCode
    });
    return { ok: true, fingerprint: res.fingerprint, sent: res.sent };
  });

  app.post('/api/telemetry/events', async (request) => {
    const body = (request.body ?? {}) as {
      events?: Array<{
        ts?: string;
        level?: 'debug' | 'info' | 'warn' | 'error';
        source?: 'ui' | 'api' | 'scan' | 'ai' | 'ipc' | 'system';
        event?: string;
        message?: string;
        detail?: Record<string, unknown>;
      }>;
      ts?: string;
      level?: 'debug' | 'info' | 'warn' | 'error';
      source?: 'ui' | 'api' | 'scan' | 'ai' | 'ipc' | 'system';
      event?: string;
      message?: string;
      detail?: Record<string, unknown>;
    };
    const items = Array.isArray(body.events)
      ? body.events.slice(0, 50)
      : body.event || body.message
        ? [body]
        : [];
    const recorder = getFlightRecorder();
    let accepted = 0;
    for (const item of items) {
      const msg = String(item.message || item.event || '').trim();
      if (!msg) continue;
      recorder.record({
        ts: item.ts,
        level: item.level || 'info',
        source: item.source || 'ui',
        event: String(item.event || 'UI_EVENT').slice(0, 64),
        message: msg.slice(0, 500),
        detail: item.detail
      });
      accepted += 1;
    }
    return { ok: true, accepted };
  });

  app.get('/api/telemetry/anomalies', async () => {
    const recorder = getFlightRecorder();
    return {
      anomalies: recorder.getAnomalies(),
      healthSnapshot: recorder.getHealthSnapshot()
    };
  });

  app.get('/api/telemetry/flight-recorder', async (request) => {
    const q = request.query as { limit?: string; source?: string; level?: string; q?: string };
    const recorder = getFlightRecorder();
    const entries = recorder.getEntries({
      limit: q.limit ? Number(q.limit) : 200,
      source: q.source,
      level: q.level,
      q: q.q
    });
    return {
      entries,
      anomalies: recorder.getAnomalies(),
      healthSnapshot: recorder.getHealthSnapshot(),
      logDir: recorder.getLogDir()
    };
  });

  app.get('/api/telemetry/flight-recorder/stream', async (request, reply) => {
    const q = request.query as { limit?: string; source?: string; level?: string };
    const recorder = getFlightRecorder();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    const sendNamedEvent = (eventName: string, ev: unknown) => {
      if (reply.raw.destroyed || reply.raw.writableEnded) return;
      reply.raw.write(`event: ${eventName}\ndata: ${JSON.stringify(ev)}\n\n`);
    };
    const backlog = recorder.getEntries({
      limit: q.limit ? Number(q.limit) : 80,
      source: q.source,
      level: q.level
    });
    sendNamedEvent('init', {
      entries: backlog,
      anomalies: recorder.getAnomalies(),
      healthSnapshot: recorder.getHealthSnapshot(),
      logDir: recorder.getLogDir()
    });
    const unsubscribe = recorder.subscribe((ev) => {
      if (q.source && q.source !== 'all') {
        if (q.source === 'errors') {
          if (ev.level !== 'error' && ev.level !== 'warn') return;
        } else if (ev.source !== q.source) {
          return;
        }
      }
      if (q.level && q.level !== 'all' && ev.level !== q.level) return;
      sendNamedEvent('log', ev);
    });
    const unsubAnom = recorder.subscribeAnomalies((anom) => {
      sendNamedEvent('anomaly', { anomaly: anom, healthSnapshot: recorder.getHealthSnapshot() });
    });
    const keepAlive = setInterval(() => {
      if (!reply.raw.destroyed && !reply.raw.writableEnded) {
        reply.raw.write(': keepalive\n\n');
      }
    }, 15_000);
    keepAlive.unref?.();
    request.raw.on('close', () => {
      clearInterval(keepAlive);
      unsubscribe();
      unsubAnom();
    });
    return reply;
  });

  app.delete('/api/telemetry/flight-recorder', async () => {
    getFlightRecorder().clear();
    return { ok: true };
  });

  app.get('/api/telemetry/flight-recorder/export', async (request, reply) => {
    const q = request.query as { format?: string; source?: string; level?: string };
    const recorder = getFlightRecorder();
    const filter = {
      limit: 1000,
      source: q.source,
      level: q.level
    };
    if (q.format === 'json') {
      reply.header('Content-Disposition', 'attachment; filename="codepulse-flight-recorder.json"');
      return { exportedAt: new Date().toISOString(), entries: recorder.getEntries(filter) };
    }
    reply.header('Content-Type', 'text/plain; charset=utf-8');
    reply.header('Content-Disposition', 'attachment; filename="codepulse-flight-recorder.log"');
    return recorder.exportText(filter);
  });

  app.get('/api/telemetry/diagnostics.zip', async (_request, reply) => {
    const aiCfg = resolveActiveAiConfig();
    const zipBytes = await getFlightRecorder().buildDiagnosticZip({
      appVersion: appVer,
      metadata: {
        aiProvider: aiCfg.provider,
        aiModel: aiCfg.model,
        airGapMode: Boolean(aiCfg.airGapMode),
        reposCount: db.listRepos().length
      }
    });
    const stamp = new Date().toISOString().slice(0, 10);
    reply.header('Content-Type', 'application/zip');
    reply.header('Content-Disposition', `attachment; filename="codepulse-diagnostics-${stamp}.zip"`);
    return reply.send(Buffer.from(zipBytes));
  });

  app.post('/api/telemetry/open-logs-folder', async () => {
    const logDir = getFlightRecorder().getLogDir();
    await fs.mkdir(logDir, { recursive: true }).catch(() => undefined);
    if (options.desktopBridge?.openLogsFolder) {
      const opened = await options.desktopBridge.openLogsFolder().catch(() => false);
      return { ok: opened, logDir, opened };
    }
    return { ok: true, logDir, opened: false };
  });

  app.get('/api/legal/docs', async () => {
    const candidates = [
      path.resolve(__dirname, '../../../..'),
      path.resolve(__dirname, '../../..'),
      ...(options.publicDir ? [path.dirname(options.publicDir)] : []),
      process.cwd()
    ];
    const readDoc = async (name: string, fallback: string) => {
      for (const baseDir of candidates) {
        try {
          return await fs.readFile(path.join(baseDir, name), 'utf8');
        } catch {
          // try next candidate root
        }
      }
      return fallback;
    };
    const [termsMd, privacyMd, licenseTxt, changelogMd] = await Promise.all([
      readDoc('TERMS.md', '# Terms of Service\nAGPL-3.0-only core / MIT SDK & templates. Visit https://github.com/codepulse-oss/CodePulse/blob/main/TERMS.md'),
      readDoc('PRIVACY.md', '# Privacy Policy\nLocal-first BYOK execution. Telemetry is enabled anonymously only when opted in and never collects code or keys. Visit https://github.com/codepulse-oss/CodePulse/blob/main/PRIVACY.md'),
      readDoc('LICENSE', 'GNU AFFERO GENERAL PUBLIC LICENSE Version 3 (AGPL-3.0-only)'),
      readDoc('CHANGELOG.md', '# CodePulse Release Highlights\nSee https://github.com/codepulse-oss/CodePulse/releases for full release notes.')
    ]);
    return { termsMd, privacyMd, licenseTxt, changelogMd };
  });

  // --- SQLite Storage Health & Maintenance ---
  const getCacheRoots = (): string[] => {
    const legacyTemp = path.join(os.tmpdir(), 'codepulse-repos');
    const resolvedManaged = path.resolve(reposCacheRoot);
    if (isSameFsPath(resolvedManaged, legacyTemp)) {
      return [resolvedManaged];
    }
    return [resolvedManaged, legacyTemp];
  };

  const computeDirSizeBytes = async (rootDir: string): Promise<number> => {
    let total = 0;
    let visited = 0;
    const MAX_ENTRIES = 50_000;
    const walk = async (dir: string, depth: number): Promise<void> => {
      if (depth > 24 || visited >= MAX_ENTRIES) return;
      const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
      for (const entry of entries) {
        if (visited >= MAX_ENTRIES) break;
        visited++;
        const full = path.join(dir, entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          await walk(full, depth + 1);
        } else if (entry.isFile()) {
          const st = await fs.lstat(full).catch(() => null);
          if (st) total += st.size;
        }
      }
    };
    await walk(rootDir, 0);
    return total;
  };

  const listCacheCloneDirs = async (): Promise<string[]> => {
    const dirs: string[] = [];
    const legacyTemp = path.join(os.tmpdir(), 'codepulse-repos');
    const managedRoot = path.resolve(reposCacheRoot);

    const legacyEntries = await fs.readdir(legacyTemp, { withFileTypes: true }).catch(() => []);
    for (const entry of legacyEntries) {
      if (entry.isDirectory()) dirs.push(path.join(legacyTemp, entry.name));
    }

    if (!isSameFsPath(managedRoot, legacyTemp)) {
      const walkManaged = async (dir: string, depth: number): Promise<void> => {
        if (depth > 4) return;
        const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
        const hasGit = entries.some((e) => e.name === '.git');
        if (depth > 0 && hasGit) {
          dirs.push(dir);
          return;
        }
        const subDirs = entries.filter((e) => e.isDirectory() && e.name !== '.git');
        if (depth > 0 && subDirs.length === 0) {
          dirs.push(dir);
          return;
        }
        for (const sub of subDirs) {
          await walkManaged(path.join(dir, sub.name), depth + 1);
        }
      };
      await walkManaged(managedRoot, 0);
    }
    return dirs;
  };

  const cleanUnusedManagedClones = async (): Promise<number> => {
    const activePaths = queue.getActiveRepoPaths();
    const cloneDirs = await listCacheCloneDirs();
    let removedDirs = 0;
    const cacheRoots = getCacheRoots();
    for (const dir of cloneDirs) {
      const isInUse = activePaths.some((p) => isSameFsPath(p, dir) || isInsideFsDir(dir, p));
      if (isInUse) continue;
      await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
      removedDirs++;
    }
    for (const repo of db.listRepos()) {
      if (!repo.localPath) continue;
      const inCache = cacheRoots.some((root) => isInsideFsDir(root, repo.localPath));
      if (!inCache) continue;
      const stillExists = await fs.access(repo.localPath).then(() => true).catch(() => false);
      if (!stillExists) {
        db.clearRepoLocalPath(repo.id);
      }
    }
    return removedDirs;
  };

  app.get('/api/storage/health', async () => {
    const storage = db.getStorageHealth();
    const cloneDirs = await listCacheCloneDirs();
    const sizes = await Promise.all(cloneDirs.map((d) => computeDirSizeBytes(d)));
    const tempClonesBytes = sizes.reduce((sum, s) => sum + s, 0);
    const tempClonesCount = cloneDirs.length;
    return {
      storage,
      tempClonesCount,
      tempClonesMb: Number((tempClonesBytes / 1_048_576).toFixed(2))
    };
  });

  app.post('/api/storage/vacuum', async (request, reply) => {
    if (!assertSameOriginIfPresent(request.headers.origin, request.headers.host)) {
      return reply.code(403).send({ error: 'Cross-origin storage mutation denied.' });
    }
    stopAllRepoAutomation?.();
    await queue.cancelAllJobs(1200);
    const opt = db.optimizeDatabase();
    if (!opt.ok) {
      return reply.code(500).send({ error: opt.error || 'Failed to compact SQLite database.' });
    }
    return { ok: true, storage: db.getStorageHealth() };
  });

  app.post('/api/storage/prune', async (request, reply) => {
    if (!assertSameOriginIfPresent(request.headers.origin, request.headers.host)) {
      return reply.code(403).send({ error: 'Cross-origin storage mutation denied.' });
    }
    const body = (request.body ?? {}) as { keepLast?: number; cleanTemp?: boolean };
    const removedJobs = db.pruneOldJobs(body.keepLast ?? 50);
    const removedTempDirs = body.cleanTemp ? await cleanUnusedManagedClones() : 0;
    return { ok: true, removedJobs, removedTempDirs, storage: db.getStorageHealth() };
  });

  app.post('/api/storage/clear-cache', async (request, reply) => {
    if (!assertSameOriginIfPresent(request.headers.origin, request.headers.host)) {
      return reply.code(403).send({ error: 'Cross-origin storage mutation denied.' });
    }
    const clearedCacheRows = db.clearApiCache();
    const removedTempDirs = await cleanUnusedManagedClones();
    return { ok: true, clearedCacheRows, removedTempDirs, storage: db.getStorageHealth() };
  });

  app.post('/api/storage/purge-history', async (request, reply) => {
    if (!assertSameOriginIfPresent(request.headers.origin, request.headers.host)) {
      return reply.code(403).send({ error: 'Cross-origin storage mutation denied.' });
    }
    const body = (request.body ?? {}) as { confirmPurge?: boolean };
    if (body.confirmPurge !== true) {
      return reply.code(400).send({ error: 'confirmPurge: true required to purge scan history.' });
    }
    stopAllRepoAutomation?.();
    await queue.cancelAllJobs(1200);
    const res = db.purgeScanHistory();
    return { ok: true, ...res, storage: db.getStorageHealth() };
  });

  app.post('/api/storage/factory-reset', async (request, reply) => {
    if (!assertSameOriginIfPresent(request.headers.origin, request.headers.host)) {
      return reply.code(403).send({ error: 'Cross-origin factory reset denied.' });
    }
    const body = (request.body ?? {}) as { confirmReset?: string };
    if (body.confirmReset !== 'RESET_ALL_DATA') {
      return reply.code(400).send({ error: 'confirmReset === "RESET_ALL_DATA" confirmation token is required.' });
    }
    stopAllRepoAutomation?.();
    await queue.cancelAllJobs(1500);
    await refreshPoller().catch(() => undefined);
    db.factoryReset();
    queue.telemetry.setOptIn(false);
    queue.telemetry.setConsentCompleted(false);
    for (const rootDir of getCacheRoots()) {
      await fs.rm(rootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
    }
    return { ok: true, resetCompleted: true, storage: db.getStorageHealth() };
  });
}
