import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { strToU8, zipSync } from 'fflate';
import { resolveCodePulsePaths } from '../utils/app-paths.js';
import { redactSecrets } from '../utils/platform.js';

export type FlightLogLevel = 'debug' | 'info' | 'warn' | 'error';
export type FlightLogSource = 'ui' | 'api' | 'scan' | 'ai' | 'ipc' | 'system';

export interface FlightRecorderInput {
  ts?: string;
  level?: FlightLogLevel;
  source: FlightLogSource;
  event: string;
  message: string;
  detail?: Record<string, unknown>;
  durationMs?: number;
  statusCode?: number;
}

export interface FlightAnomaly {
  id: string;
  ts: string;
  severity: 'warn' | 'error';
  category:
    | 'crash'
    | 'http_failure'
    | 'slow_route'
    | 'duplicate_request'
    | 'engine_degradation'
    | 'stalled_scan'
    | 'ai_rate_limit'
    | 'memory_pressure';
  component: string;
  title: string;
  diagnosis: string;
  eventRef?: string;
  count: number;
}

export interface FlightHealthSnapshot {
  status: 'healthy' | 'degraded' | 'error';
  anomalyCount: number;
  errorCount: number;
  warnCount: number;
  rssMb: number;
  uptimeSec: number;
  hydratedFromDisk: number;
  checkedAt: string;
}

export interface FlightRecorderEntry {
  seq: number;
  ts: string;
  level: FlightLogLevel;
  source: FlightLogSource;
  event: string;
  message: string;
  detail?: Record<string, unknown>;
  durationMs?: number;
  statusCode?: number;
}

export interface FlightRecorderFilter {
  source?: string;
  level?: string;
  q?: string;
  limit?: number;
}

const MAX_ROTATED_FILES = 5;
const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB
const MAX_RING_ENTRIES = 2000;

function sanitizeRecordValue(val: unknown, depth = 0): unknown {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') return redactSecrets(val).slice(0, 1200);
  if (typeof val === 'number' || typeof val === 'boolean') return val;
  if (depth >= 4) return '[TRUNCATED]';
  if (Array.isArray(val)) {
    return val.slice(0, 30).map((item) => sanitizeRecordValue(item, depth + 1));
  }
  if (typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [rawKey, rawVal] of Object.entries(val as Record<string, unknown>).slice(0, 30)) {
      const k = redactSecrets(rawKey).slice(0, 64);
      if (/^(?:apikey|api_key|token|secret|password|passwd|authorization|cookie|privatekey|private_key)$/i.test(k)) {
        out[k] = '[REDACTED_SECRET]';
      } else {
        out[k] = sanitizeRecordValue(rawVal, depth + 1);
      }
    }
    return out;
  }
  return redactSecrets(String(val)).slice(0, 400);
}

/**
 * Check that a resolved log directory is never located inside an OS read-only install directory
 * such as Windows `Program Files` or `process.execPath` installation folders.
 */
function ensureSafeWritableLogDir(candidate: string): string {
  const abs = path.resolve(candidate);
  if (process.platform === 'win32') {
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const cmp = abs.toLowerCase();
    if (cmp.startsWith(pf.toLowerCase()) || cmp.startsWith(pf86.toLowerCase())) {
      return path.join(os.tmpdir(), 'codepulse-logs');
    }
  }
  return abs;
}

export class FlightRecorder {
  private readonly buffer: FlightRecorderEntry[] = [];
  private readonly listeners = new Set<(entry: FlightRecorderEntry) => void>();
  private readonly anomalyListeners = new Set<(anomaly: FlightAnomaly) => void>();
  private readonly anomalies: FlightAnomaly[] = [];
  private readonly anomalyByKey = new Map<string, { lastTs: number; idx: number }>();
  private readonly recentApiCalls = new Map<string, number[]>();
  private readonly activeJobLastActivity = new Map<string, { lastTs: number; inRateLimitWait: boolean }>();
  private seq = 0;
  private logDir: string;
  private maxFileBytes: number;
  private diskWriteEnabled: boolean;
  private hydratedFromDisk = 0;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(options: { logDir?: string; maxFileBytes?: number; diskWriteEnabled?: boolean; hydrate?: boolean } = {}) {
    const defaults = resolveCodePulsePaths();
    this.logDir = ensureSafeWritableLogDir(options.logDir || process.env.CODEPULSE_LOG_DIR?.trim() || defaults.logs);
    this.maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
    this.diskWriteEnabled = options.diskWriteEnabled ?? process.env.CODEPULSE_FLIGHT_FORWARD_ONLY !== '1';
    if (options.hydrate !== false && this.diskWriteEnabled) {
      this.hydrateRecentFromDisk(400);
    }
  }

  setDiskWriteEnabled(enabled: boolean): void {
    this.diskWriteEnabled = enabled;
  }

  private hydrateRecentFromDisk(maxLines: number): void {
    try {
      const target = this.getCurrentFilePath();
      if (!fsSync.existsSync(target)) return;
      const raw = fsSync.readFileSync(target, 'utf8');
      const lines = raw.split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
      const slice = lines.slice(-maxLines);
      for (const line of slice) {
        try {
          const parsed = JSON.parse(line) as Partial<FlightRecorderEntry>;
          if (!parsed.event || !parsed.source) continue;
          const entry: FlightRecorderEntry = {
            seq: ++this.seq,
            ts: typeof parsed.ts === 'string' && !Number.isNaN(Date.parse(parsed.ts)) ? parsed.ts : new Date().toISOString(),
            level: (parsed.level as FlightLogLevel) || 'info',
            source: (parsed.source as FlightLogSource) || 'system',
            event: redactSecrets(String(parsed.event)).slice(0, 96),
            message: redactSecrets(String(parsed.message || '')).slice(0, 1000),
            ...(parsed.detail && typeof parsed.detail === 'object' ? { detail: sanitizeRecordValue(parsed.detail) as Record<string, unknown> } : {}),
            ...(typeof parsed.durationMs === 'number' ? { durationMs: parsed.durationMs } : {}),
            ...(typeof parsed.statusCode === 'number' ? { statusCode: parsed.statusCode } : {})
          };
          this.buffer.push(entry);
          this.hydratedFromDisk++;
        } catch {
          // Skip corrupt/partial trailing line cleanly
        }
      }
    } catch {
      // Unreadable or absent log file
    }
  }

  private resolveSafeTimestamp(candidate?: string): string {
    const nowMs = Date.now();
    if (candidate) {
      const parsedMs = Date.parse(candidate);
      if (Number.isFinite(parsedMs) && Math.abs(nowMs - parsedMs) <= 10 * 60 * 1000) {
        return new Date(parsedMs).toISOString();
      }
    }
    return new Date(nowMs).toISOString();
  }

  private raiseAnomaly(
    dedupKey: string,
    anomaly: Omit<FlightAnomaly, 'id' | 'ts' | 'count'>,
    cooldownMs = 30_000
  ): void {
    const now = Date.now();
    const prev = this.anomalyByKey.get(dedupKey);
    if (prev && now - prev.lastTs < cooldownMs) {
      const existing = this.anomalies[prev.idx];
      if (existing) {
        existing.count += 1;
        existing.ts = new Date(now).toISOString();
      }
      prev.lastTs = now;
      return;
    }
    const created: FlightAnomaly = {
      id: `anom-${now.toString(36)}-${this.anomalies.length + 1}`,
      ts: new Date(now).toISOString(),
      ...anomaly,
      count: 1
    };
    this.anomalies.push(created);
    if (this.anomalies.length > 200) {
      this.anomalies.splice(0, this.anomalies.length - 200);
    }
    this.anomalyByKey.set(dedupKey, { lastTs: now, idx: this.anomalies.length - 1 });
    for (const cb of this.anomalyListeners) {
      try {
        cb(created);
      } catch {
        // Never disrupt caller
      }
    }
  }

  private analyzeEntryForAnomalies(entry: FlightRecorderEntry): void {
    const evLower = entry.event.toLowerCase();
    const msgLower = entry.message.toLowerCase();
    const now = Date.now();

    // Track active scan job liveness for stalled watchdog
    const jobMatch = /\[job:([A-Za-z0-9_-]+)\]/.exec(entry.message);
    if (jobMatch?.[1]) {
      const jid = jobMatch[1];
      if (evLower === 'job_completed' || evLower === 'job_failed' || evLower === 'job_cancelled') {
        this.activeJobLastActivity.delete(jid);
      } else {
        this.activeJobLastActivity.set(jid, {
          lastTs: now,
          inRateLimitWait: /rate_limit|retry after|waiting \d+s/i.test(entry.event + ' ' + entry.message)
        });
      }
    }

    // 1. UI / Desktop crashes
    if (
      /window\.onerror|unhandledrejection|render-process-gone|uncaughtexception|unresponsive|console\.error/.test(evLower)
    ) {
      this.raiseAnomaly(`crash:${evLower}:${entry.message.slice(0, 60)}`, {
        severity: 'error',
        category: 'crash',
        component: entry.source,
        title: `Runtime crash / uncaught error (${entry.event})`,
        diagnosis: entry.message.slice(0, 260),
        eventRef: `${entry.source}/${entry.event}`
      });
    }

    // 2. HTTP failures (>= 400, excluding user cancel) & slow routes (> 2500ms)
    if (entry.source === 'api' && typeof entry.statusCode === 'number' && entry.statusCode >= 400) {
      if (!/cancel|abort/i.test(entry.message)) {
        this.raiseAnomaly(`http:${entry.event}:${entry.statusCode}`, {
          severity: entry.statusCode >= 500 ? 'error' : 'warn',
          category: 'http_failure',
          component: 'api',
          title: `API request failed (HTTP ${entry.statusCode}) on ${entry.event}`,
          diagnosis: entry.message.slice(0, 240),
          eventRef: `${entry.source}/${entry.event}`
        });
      }
    }
    if (entry.source === 'api' && typeof entry.durationMs === 'number' && entry.durationMs > 2500) {
      this.raiseAnomaly(`slow:${entry.event}`, {
        severity: 'warn',
        category: 'slow_route',
        component: 'api',
        title: `Slow API route (${entry.durationMs}ms) on ${entry.event}`,
        diagnosis: `Endpoint exceeded 2.5s latency budget: ${entry.message.slice(0, 180)}`,
        eventRef: `${entry.source}/${entry.event}`
      });
    }

    // 3. Duplicate API request storm (>= 3 identical calls inside 2000ms)
    if (entry.source === 'api' && /^(?:GET|POST|PUT|DELETE|PATCH)\s+\/api\//i.test(entry.event)) {
      const arr = (this.recentApiCalls.get(entry.event) ?? []).filter((t) => now - t <= 2000);
      arr.push(now);
      this.recentApiCalls.set(entry.event, arr);
      if (arr.length >= 3 && !/\/api\/telemetry\//i.test(entry.event)) {
        this.raiseAnomaly(`dup:${entry.event}`, {
          severity: 'warn',
          category: 'duplicate_request',
          component: 'ui/api',
          title: `Duplicate request burst on ${entry.event} (${arr.length}× in 2s)`,
          diagnosis: 'Frontend triggered the same API route repeatedly inside 2 seconds; deduplicate polling/hydration.',
          eventRef: entry.event
        });
      }
      if (this.recentApiCalls.size > 120) {
        this.recentApiCalls.clear();
      }
    }

    // 4. Silent engine degradation
    if (
      /partial_coverage|batch_error|parse_error|degraded|engine_fallback/.test(evLower) ||
      /0\/\d+\s+files\s+audited|degraded|circuit\s+breaker\s+is\s+open/i.test(msgLower)
    ) {
      this.raiseAnomaly(`deg:${evLower}:${entry.source}`, {
        severity: 'warn',
        category: 'engine_degradation',
        component: entry.source,
        title: `Engine degradation detected (${entry.event})`,
        diagnosis: entry.message.slice(0, 260),
        eventRef: `${entry.source}/${entry.event}`
      });
    }

    // 5. AI rate-limit / auth / billing failures
    if (
      entry.source === 'ai' &&
      (entry.statusCode === 401 ||
        entry.statusCode === 402 ||
        entry.statusCode === 403 ||
        entry.statusCode === 429 ||
        /disabled_for_run|free_limit|rate_limit|quota/i.test(evLower + ' ' + msgLower))
    ) {
      this.raiseAnomaly(`ai:${entry.statusCode || evLower}`, {
        severity: entry.statusCode === 401 || entry.statusCode === 403 ? 'error' : 'warn',
        category: 'ai_rate_limit',
        component: 'ai',
        title: `AI provider limit/auth issue (${entry.statusCode ? `HTTP ${entry.statusCode}` : entry.event})`,
        diagnosis: entry.message.slice(0, 260),
        eventRef: `${entry.source}/${entry.event}`
      });
    }

    // 6. Memory pressure / event-loop lag
    const rssMb = Math.round(process.memoryUsage().rss / (1024 * 1024));
    if (rssMb > 1536) {
      this.raiseAnomaly('mem:high_rss', {
        severity: 'warn',
        category: 'memory_pressure',
        component: 'system',
        title: `High process memory usage (${rssMb} MB RSS)`,
        diagnosis: 'Node/Electron process exceeded 1.5 GB RSS threshold; check active scan concurrency or WASM disposal.'
      }, 60_000);
    }
    if (entry.event === 'event_loop_lag' && (entry.durationMs ?? 0) > 500) {
      this.raiseAnomaly('mem:event_loop_lag', {
        severity: 'warn',
        category: 'memory_pressure',
        component: 'system',
        title: `Event-loop stall detected (${entry.durationMs}ms lag)`,
        diagnosis: 'Main thread was blocked > 500ms; heavy synchronous work should stay in worker threads.'
      });
    }
  }

  checkStalledJobs(activeJobIds: string[], nowMs = Date.now(), thresholdMs = 75_000): FlightAnomaly[] {
    const found: FlightAnomaly[] = [];
    for (const jid of activeJobIds) {
      const state = this.activeJobLastActivity.get(jid);
      if (!state || state.inRateLimitWait) continue;
      if (nowMs - state.lastTs > thresholdMs) {
        const elapsedSec = Math.round((nowMs - state.lastTs) / 1000);
        this.raiseAnomaly(`stalled:${jid}`, {
          severity: 'warn',
          category: 'stalled_scan',
          component: 'scan',
          title: `Stalled scan watchdog: job ${jid} silent for ${elapsedSec}s`,
          diagnosis: `Active job "${jid}" emitted zero progress or Flight Recorder events for over ${thresholdMs / 1000}s outside rate-limit cooldown.`
        }, 60_000);
        const latest = this.anomalies[this.anomalies.length - 1];
        if (latest) found.push(latest);
      }
    }
    return found;
  }

  getAnomalies(): FlightAnomaly[] {
    return this.anomalies.slice(-100);
  }

  subscribeAnomalies(listener: (anomaly: FlightAnomaly) => void): () => void {
    this.anomalyListeners.add(listener);
    return () => {
      this.anomalyListeners.delete(listener);
    };
  }

  getHealthSnapshot(): FlightHealthSnapshot {
    const errorCount = this.anomalies.filter((a) => a.severity === 'error').length;
    const warnCount = this.anomalies.filter((a) => a.severity === 'warn').length;
    return {
      status: errorCount > 0 ? 'error' : warnCount > 0 ? 'degraded' : 'healthy',
      anomalyCount: this.anomalies.length,
      errorCount,
      warnCount,
      rssMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
      uptimeSec: Math.round(process.uptime()),
      hydratedFromDisk: this.hydratedFromDisk,
      checkedAt: new Date().toISOString()
    };
  }

  getLogDir(): string {
    return this.logDir;
  }

  getCurrentFilePath(date = new Date()): string {
    const day = date.toISOString().slice(0, 10);
    return path.join(this.logDir, `activity-flight-${day}.ndjson`);
  }

  record(input: FlightRecorderInput): FlightRecorderEntry {
    const entry: FlightRecorderEntry = {
      seq: ++this.seq,
      ts: this.resolveSafeTimestamp(input.ts),
      level: input.level ?? 'info',
      source: input.source,
      event: redactSecrets(input.event || 'event').slice(0, 96),
      message: redactSecrets(input.message || '').slice(0, 1000),
      ...(input.detail ? { detail: sanitizeRecordValue(input.detail) as Record<string, unknown> } : {}),
      ...(typeof input.durationMs === 'number' && Number.isFinite(input.durationMs)
        ? { durationMs: Math.max(0, Math.round(input.durationMs)) }
        : {}),
      ...(typeof input.statusCode === 'number' ? { statusCode: input.statusCode } : {})
    };

    this.buffer.push(entry);
    if (this.buffer.length > MAX_RING_ENTRIES) {
      this.buffer.splice(0, this.buffer.length - MAX_RING_ENTRIES);
    }

    this.analyzeEntryForAnomalies(entry);

    for (const cb of this.listeners) {
      try {
        cb(entry);
      } catch {
        // Never allow listener errors to disrupt app flow
      }
    }

    if (this.diskWriteEnabled) {
      this.enqueueDiskAppend(entry);
    }
    return entry;
  }

  recordSync(input: FlightRecorderInput): FlightRecorderEntry {
    const entry = this.record(input);
    try {
      const target = this.getCurrentFilePath();
      fsSync.mkdirSync(this.logDir, { recursive: true });
      const line = JSON.stringify(entry) + '\n';
      this.rotateIfNeededSync(target, Buffer.byteLength(line, 'utf8'));
      fsSync.appendFileSync(target, line, 'utf8');
    } catch {
      // Safe no-op if disk is read-only during shutdown
    }
    return entry;
  }

  private enqueueDiskAppend(entry: FlightRecorderEntry): void {
    const line = JSON.stringify(entry) + '\n';
    const target = this.getCurrentFilePath();
    this.writeChain = this.writeChain
      .then(async () => {
        await fs.mkdir(this.logDir, { recursive: true });
        await this.rotateIfNeeded(target, Buffer.byteLength(line, 'utf8'));
        await fs.appendFile(target, line, 'utf8');
      })
      .catch(() => undefined);
  }

  async flushPendingWrites(): Promise<void> {
    await this.writeChain;
  }

  private async rotateIfNeeded(targetPath: string, nextBytes: number): Promise<void> {
    try {
      const st = await fs.stat(targetPath);
      if (st.size + nextBytes <= this.maxFileBytes) return;
      for (let idx = MAX_ROTATED_FILES - 1; idx >= 1; idx--) {
        const src = `${targetPath}.${idx}`;
        const dst = `${targetPath}.${idx + 1}`;
        await fs.rm(dst, { force: true }).catch(() => undefined);
        await fs.rename(src, dst).catch(() => undefined);
      }
      await fs.rename(targetPath, `${targetPath}.1`).catch(() => undefined);
      await this.pruneExcessRotatedFiles();
    } catch {
      // File does not exist yet
    }
  }

  private rotateIfNeededSync(targetPath: string, nextBytes: number): void {
    try {
      if (!fsSync.existsSync(targetPath)) return;
      const st = fsSync.statSync(targetPath);
      if (st.size + nextBytes <= this.maxFileBytes) return;
      for (let idx = MAX_ROTATED_FILES - 1; idx >= 1; idx--) {
        const src = `${targetPath}.${idx}`;
        const dst = `${targetPath}.${idx + 1}`;
        if (fsSync.existsSync(dst)) fsSync.unlinkSync(dst);
        if (fsSync.existsSync(src)) fsSync.renameSync(src, dst);
      }
      fsSync.renameSync(targetPath, `${targetPath}.1`);
    } catch {
      // Ignore sync rotation failure
    }
  }

  private async pruneExcessRotatedFiles(): Promise<void> {
    try {
      const names = await fs.readdir(this.logDir);
      const flightFiles = names.filter((n) => n.startsWith('activity-flight-'));
      if (flightFiles.length <= MAX_ROTATED_FILES) return;
      const withStats = await Promise.all(
        flightFiles.map(async (name) => {
          const full = path.join(this.logDir, name);
          const st = await fs.stat(full).catch(() => null);
          return { full, mtimeMs: st?.mtimeMs ?? 0 };
        })
      );
      withStats.sort((a, b) => b.mtimeMs - a.mtimeMs);
      for (const stale of withStats.slice(MAX_ROTATED_FILES)) {
        await fs.rm(stale.full, { force: true }).catch(() => undefined);
      }
    } catch {
      // ignore prune errors
    }
  }

  getEntries(filter: FlightRecorderFilter = {}): FlightRecorderEntry[] {
    const sourceFilter = filter.source?.trim().toLowerCase();
    const levelFilter = filter.level?.trim().toLowerCase();
    const q = filter.q?.trim().toLowerCase();
    const limit = Math.max(1, Math.min(MAX_RING_ENTRIES, filter.limit ?? 500));

    let items = this.buffer;
    if (sourceFilter && sourceFilter !== 'all') {
      if (sourceFilter === 'errors') {
        items = items.filter((e) => e.level === 'error' || e.level === 'warn');
      } else {
        items = items.filter((e) => e.source === sourceFilter);
      }
    }
    if (levelFilter && levelFilter !== 'all') {
      items = items.filter((e) => e.level === levelFilter);
    }
    if (q) {
      items = items.filter(
        (e) =>
          e.event.toLowerCase().includes(q) ||
          e.message.toLowerCase().includes(q) ||
          e.source.toLowerCase().includes(q) ||
          (e.detail ? JSON.stringify(e.detail).toLowerCase().includes(q) : false)
      );
    }
    return items.slice(-limit);
  }

  subscribe(listener: (entry: FlightRecorderEntry) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  clear(): void {
    this.buffer.length = 0;
    this.anomalies.length = 0;
    this.anomalyByKey.clear();
  }

  exportText(filter: FlightRecorderFilter = {}): string {
    return this.getEntries({ ...filter, limit: filter.limit ?? MAX_RING_ENTRIES })
      .map((e) => {
        const statusPart = e.statusCode ? ` [${e.statusCode}]` : '';
        const durPart = e.durationMs !== undefined ? ` (${e.durationMs}ms)` : '';
        const detailPart = e.detail ? ` ${JSON.stringify(e.detail)}` : '';
        return `[${e.ts}] [${e.level.toUpperCase()}] [${e.source}] ${e.event}${statusPart}${durPart}: ${e.message}${detailPart}`;
      })
      .join('\n');
  }

  exportJson(filter: FlightRecorderFilter = {}): string {
    return JSON.stringify(this.getEntries({ ...filter, limit: filter.limit ?? MAX_RING_ENTRIES }), null, 2);
  }

  async buildDiagnosticZip(extra: { appVersion?: string; metadata?: Record<string, unknown> } = {}): Promise<Uint8Array> {
    await this.flushPendingWrites();
    const entries = this.getEntries({ limit: MAX_RING_ENTRIES });
    const ndjson = entries.map((e) => JSON.stringify(e)).join('\n') + (entries.length ? '\n' : '');
    const envReport = {
      generatedAt: new Date().toISOString(),
      appVersion: extra.appVersion || 'unknown',
      platform: process.platform,
      arch: process.arch,
      nodeVersion: process.version,
      logDir: redactSecrets(this.logDir),
      ...(extra.metadata ? { metadata: sanitizeRecordValue(extra.metadata) } : {})
    };

    const files: Record<string, Uint8Array> = {
      'flight-recorder.ndjson': strToU8(redactSecrets(ndjson)),
      'flight-recorder.log': strToU8(redactSecrets(this.exportText())),
      'environment.json': strToU8(JSON.stringify(envReport, null, 2) + '\n'),
      'anomalies.json': strToU8(JSON.stringify(this.getAnomalies(), null, 2) + '\n'),
      'health-snapshot.json': strToU8(JSON.stringify(this.getHealthSnapshot(), null, 2) + '\n')
    };

    const crashLogPath = process.env.CODEPULSE_CRASH_LOG_PATH || path.join(os.homedir(), '.codepulse', 'crash.log');
    try {
      const rawCrash = await fs.readFile(crashLogPath, 'utf8');
      files['crash-tail.log'] = strToU8(redactSecrets(rawCrash.slice(-64_000)));
    } catch {
      // Optional crash log
    }

    return zipSync(files, { level: 6 });
  }
}

let sharedRecorder: FlightRecorder | null = null;

export function getFlightRecorder(): FlightRecorder {
  if (!sharedRecorder) {
    sharedRecorder = new FlightRecorder();
  }
  return sharedRecorder;
}

export function resetFlightRecorderForTest(opts?: {
  logDir?: string;
  maxFileBytes?: number;
  diskWriteEnabled?: boolean;
  hydrate?: boolean;
}): FlightRecorder {
  sharedRecorder = new FlightRecorder(opts);
  return sharedRecorder;
}
