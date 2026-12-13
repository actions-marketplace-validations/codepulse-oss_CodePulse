import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { maskSecrets, trimTrailingSlashes } from '../utils/platform.js';
import { getFlightRecorder } from './flight-recorder.js';

const MAX_CRASH_LOG_BYTES = 2 * 1024 * 1024; // 2 MB

export interface SanitizedCrashSummary {
  errorComponent: string;
  errorCode: string;
  errorFingerprint: string;
  sanitizedMessage: string;
  localStack: string;
}

/**
 * Strip local filesystem paths, file URIs, HTTP(S) URLs, query strings,
 * emails, and secrets from any runtime error before storing or transmitting.
 */
export function sanitizeCrashText(raw: string): string {
  const masked = maskSecrets(String(raw || ''));
  return masked
    .replace(/file:\/\/\/?[^\s)'"]+/gi, '<file-uri>')
    .replace(/https?:\/\/[^\s?#"')]+(?:\?[^\s#"')]*)?/gi, '<url>')
    .replace(/[A-Za-z]:\\(?:[^\\\s:'")]+\\)*[^\\\s:'")]+/g, '<win-path>')
    .replace(/\/(?:Users|home|var|tmp|opt|etc|app|workspace|mnt|Volumes)\/[^\s:'")]+/g, '<unix-path>')
    .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, '<email>')
    .slice(0, 600);
}

/**
 * Normalize an arbitrary thrown value into a deterministic, zero-PII crash fingerprint
 * suitable for privacy-first telemetry and local diagnostic logs.
 */
export function sanitizeCrashReport(err: unknown, component: string, explicitCode?: string): SanitizedCrashSummary {
  const errorObj = err instanceof Error ? err : null;
  const rawMessage = errorObj ? errorObj.message : typeof err === 'string' ? err : String(err ?? 'Unknown error');
  const rawCode =
    explicitCode ||
    (err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
      ? (err as { code: string }).code
      : errorObj?.name || 'UNHANDLED_ERROR');

  const errorComponent = String(component || 'unknown')
    .replace(/[^a-z0-9_-]/gi, '-')
    .slice(0, 32) || 'unknown';
  const errorCode = sanitizeCrashText(rawCode)
    .replace(/[^a-z0-9_.:-]/gi, '_')
    .slice(0, 64) || 'UNHANDLED_ERROR';
  const sanitizedMessage = sanitizeCrashText(rawMessage);
  const msgHead = sanitizedMessage.replace(/\d+/g, '#').slice(0, 140);
  const errorFingerprint = crypto
    .createHash('sha256')
    .update(`${errorComponent}:${errorCode}:${msgHead}`)
    .digest('hex')
    .slice(0, 16);

  const rawStack = errorObj?.stack ? errorObj.stack : sanitizedMessage;
  const localStack = sanitizeCrashText(rawStack).slice(0, 1500);

  return {
    errorComponent,
    errorCode,
    errorFingerprint,
    sanitizedMessage,
    localStack
  };
}

/**
 * Append a masked, rotated entry to `~/.codepulse/crash.log` (max 2 MB, rotated to `.log.1`).
 * Always succeeds safely without throwing into caller error handlers.
 */
export async function writeLocalCrashLog(input: {
  component: string;
  error: unknown;
  detail?: string;
  logPath?: string;
}): Promise<{ logPath: string; summary: SanitizedCrashSummary }> {
  const targetPath = path.resolve(
    input.logPath || process.env.CODEPULSE_CRASH_LOG_PATH || path.join(os.homedir(), '.codepulse', 'crash.log')
  );
  const summary = sanitizeCrashReport(input.error, input.component);
  const safeDetail = input.detail ? sanitizeCrashText(input.detail) : '';
  getFlightRecorder().record({
    level: 'error',
    source: input.component.includes('desktop') ? 'ipc' : 'system',
    event: summary.errorCode,
    message: summary.sanitizedMessage,
    detail: { ...(safeDetail ? { detail: safeDetail } : {}), fingerprint: summary.errorFingerprint }
  });

  const entry = [
    `[${new Date().toISOString()}] [${summary.errorComponent}] ${summary.errorCode} (${summary.errorFingerprint})`,
    `Message: ${summary.sanitizedMessage}`,
    safeDetail ? `Detail: ${safeDetail}` : null,
    `Stack:\n${summary.localStack}`,
    '---'
  ]
    .filter(Boolean)
    .join('\n') + '\n';

  try {
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    try {
      const st = await fs.stat(targetPath);
      if (st.size + Buffer.byteLength(entry, 'utf8') > MAX_CRASH_LOG_BYTES) {
        const rotated = `${targetPath}.1`;
        await fs.unlink(rotated).catch(() => undefined);
        await fs.rename(targetPath, rotated).catch(() => undefined);
      }
    } catch {
      // Log file does not exist yet
    }
    await fs.appendFile(targetPath, entry, 'utf8');
  } catch {
    // Logging must never mask original crash handling
  }

  return { logPath: targetPath, summary };
}

/**
 * Synchronous crash log writer for Electron `uncaughtException` / exit hooks.
 */
export function writeLocalCrashLogSync(input: {
  component: string;
  error: unknown;
  detail?: string;
  logPath?: string;
}): SanitizedCrashSummary {
  const targetPath = path.resolve(
    input.logPath || process.env.CODEPULSE_CRASH_LOG_PATH || path.join(os.homedir(), '.codepulse', 'crash.log')
  );
  const summary = sanitizeCrashReport(input.error, input.component);
  const safeDetail = input.detail ? sanitizeCrashText(input.detail) : '';
  getFlightRecorder().recordSync({
    level: 'error',
    source: input.component.includes('desktop') ? 'ipc' : 'system',
    event: summary.errorCode,
    message: summary.sanitizedMessage,
    detail: { ...(safeDetail ? { detail: safeDetail } : {}), fingerprint: summary.errorFingerprint }
  });
  const entry = [
    `[${new Date().toISOString()}] [${summary.errorComponent}] ${summary.errorCode} (${summary.errorFingerprint})`,
    `Message: ${summary.sanitizedMessage}`,
    safeDetail ? `Detail: ${safeDetail}` : null,
    `Stack:\n${summary.localStack}`,
    '---'
  ]
    .filter(Boolean)
    .join('\n') + '\n';

  try {
    fsSync.mkdirSync(path.dirname(targetPath), { recursive: true });
    if (fsSync.existsSync(targetPath)) {
      const st = fsSync.statSync(targetPath);
      if (st.size + Buffer.byteLength(entry, 'utf8') > MAX_CRASH_LOG_BYTES) {
        const rotated = `${targetPath}.1`;
        if (fsSync.existsSync(rotated)) fsSync.unlinkSync(rotated);
        fsSync.renameSync(targetPath, rotated);
      }
    }
    fsSync.appendFileSync(targetPath, entry, 'utf8');
  } catch {
    // Safe fallback
  }
  return summary;
}

export async function testTelemetryHealth(
  endpoint: string,
  fetchImpl: typeof fetch = fetch
): Promise<{ ok: boolean; endpoint: string; status: number; latencyMs: number; service?: string; error?: string }> {
  const base = trimTrailingSlashes(endpoint);
  const healthUrl = base.endsWith('/health') ? base : `${base}/health`;
  const start = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetchImpl(healthUrl, { method: 'GET', signal: controller.signal });
    const latencyMs = Math.round(performance.now() - start);
    const json = (await res.json().catch(() => ({}))) as { ok?: boolean; service?: string };
    return {
      ok: res.ok && json.ok !== false,
      endpoint: healthUrl,
      status: res.status,
      latencyMs,
      service: json.service
    };
  } catch (err) {
    return {
      ok: false,
      endpoint: healthUrl,
      status: 0,
      latencyMs: Math.round(performance.now() - start),
      error: (err as Error).message
    };
  } finally {
    clearTimeout(timer);
  }
}
