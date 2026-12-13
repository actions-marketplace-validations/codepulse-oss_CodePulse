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
  level?: FlightLogLevel;
  source: FlightLogSource;
  event: string;
  message: string;
  detail?: Record<string, unknown>;
  durationMs?: number;
  statusCode?: number;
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
  private seq = 0;
  private logDir: string;
  private maxFileBytes: number;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(options: { logDir?: string; maxFileBytes?: number } = {}) {
    const defaults = resolveCodePulsePaths();
    this.logDir = ensureSafeWritableLogDir(options.logDir || process.env.CODEPULSE_LOG_DIR?.trim() || defaults.logs);
    this.maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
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
      ts: new Date().toISOString(),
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

    for (const cb of this.listeners) {
      try {
        cb(entry);
      } catch {
        // Never allow listener errors to disrupt app flow
      }
    }

    this.enqueueDiskAppend(entry);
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
      'environment.json': strToU8(JSON.stringify(envReport, null, 2) + '\n')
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

export function resetFlightRecorderForTest(opts?: { logDir?: string; maxFileBytes?: number }): FlightRecorder {
  sharedRecorder = new FlightRecorder(opts);
  return sharedRecorder;
}
