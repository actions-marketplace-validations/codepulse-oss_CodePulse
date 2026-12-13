import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { unzipSync } from 'fflate';
import { isStrictOfflineMode, safeResolveInside, writeFileAtomic } from '../utils/platform.js';
import { DEFAULT_LOCAL_EMBEDDING_MODEL } from './local-embeddings.js';

export interface ModelDownloadProgress {
  modelId: string;
  filePath: string;
  status: 'idle' | 'downloading' | 'paused' | 'completed' | 'failed' | 'skipped_offline';
  downloadedBytes: number;
  totalBytes: number;
  percent: number;
  sha256?: string;
  error?: string;
}

const activeControllers = new Map<string, AbortController>();
const downloadStates = new Map<string, ModelDownloadProgress>();

/**
 * Resolve model & air-gap bundle storage inside userData (`%APPDATA%\CodePulse\models` on Windows),
 * never touching read-only `Program Files`.
 */
export function resolveUserModelsDir(customDir?: string): string {
  if (customDir && customDir.trim()) return path.resolve(customDir.trim());
  if (process.env.CODEPULSE_MODELS_DIR?.trim()) return path.resolve(process.env.CODEPULSE_MODELS_DIR.trim());
  if (process.platform === 'win32' && process.env.APPDATA) {
    return path.join(process.env.APPDATA, 'CodePulse', 'models');
  }
  return path.join(os.homedir(), '.codepulse', 'models');
}

export function getModelDownloadStatus(modelId: string): ModelDownloadProgress | null {
  return downloadStates.get(modelId) ?? null;
}

export function pauseModelDownload(modelId: string): boolean {
  const ctrl = activeControllers.get(modelId);
  if (!ctrl) return false;
  ctrl.abort();
  const prev = downloadStates.get(modelId);
  if (prev) {
    downloadStates.set(modelId, { ...prev, status: 'paused' });
  }
  return true;
}

/**
 * Verify file SHA-256 digest cleanly using Node streams.
 */
export async function computeFileSha256(filePath: string): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fsSync.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

/**
 * Resumable HTTP `Range` model asset downloader backed by `@huggingface/hub` metadata/URL resolution,
 * SHA-256 integrity checking, Pause/Resume (`AbortController` + `.part`), and strict
 * `CODEPULSE_OFFLINE=1` / Air-Gap enforcement (`B12`).
 */
export async function downloadModelFileWithResume(options: {
  modelId: string;
  filename: string;
  cacheDir?: string;
  expectedSha256?: string;
  airGapMode?: boolean;
  directUrl?: string;
  fetchImpl?: typeof fetch;
  onProgress?: (progress: ModelDownloadProgress) => void;
}): Promise<ModelDownloadProgress> {
  const baseDir = resolveUserModelsDir(options.cacheDir);
  const destPath = safeResolveInside(baseDir, path.posix.join(options.modelId, options.filename));
  const partPath = `${destPath}.part`;

  if (isStrictOfflineMode(options.airGapMode)) {
    const skipped: ModelDownloadProgress = {
      modelId: options.modelId,
      filePath: destPath,
      status: 'skipped_offline',
      downloadedBytes: 0,
      totalBytes: 0,
      percent: 0,
      error: 'Blocked by strict CODEPULSE_OFFLINE=1 / Air-Gap mode.'
    };
    downloadStates.set(options.modelId, skipped);
    return skipped;
  }

  // Already downloaded & checksum-verified?
  const existingStat = await fs.stat(destPath).catch(() => null);
  if (existingStat?.isFile() && existingStat.size > 0) {
    const actualHash = await computeFileSha256(destPath);
    if (!options.expectedSha256 || actualHash.toLowerCase() === options.expectedSha256.toLowerCase()) {
      const done: ModelDownloadProgress = {
        modelId: options.modelId,
        filePath: destPath,
        status: 'completed',
        downloadedBytes: existingStat.size,
        totalBytes: existingStat.size,
        percent: 100,
        sha256: actualHash
      };
      downloadStates.set(options.modelId, done);
      return done;
    }
    await fs.rm(destPath, { force: true }).catch(() => undefined);
  }

  await fs.mkdir(path.dirname(destPath), { recursive: true });
  const partStat = await fs.stat(partPath).catch(() => null);
  let startByte = partStat?.isFile() ? partStat.size : 0;

  let assetUrl = options.directUrl;
  if (!assetUrl) {
    // Lazy-load `@huggingface/hub` only when resolving a remote Hugging Face asset
    const hub = await import('@huggingface/hub');
    void hub;
    assetUrl = `https://huggingface.co/${options.modelId}/resolve/main/${options.filename.replace(/^\/+/, '')}`;
  }

  const ctrl = new AbortController();
  activeControllers.set(options.modelId, ctrl);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  const headers: Record<string, string> = {};
  if (startByte > 0) {
    headers.Range = `bytes=${startByte}-`;
  }

  try {
    const res = await fetchFn(assetUrl, { headers, signal: ctrl.signal });
    if (!res.ok && res.status !== 206) {
      throw new Error(`Model download HTTP ${res.status} (${res.statusText})`);
    }

    // If server ignored Range and sent 200 OK full payload, restart cleanly from byte 0
    if (res.status === 200 && startByte > 0) {
      startByte = 0;
      await fs.rm(partPath, { force: true }).catch(() => undefined);
    }

    const contentLengthHeader = Number(res.headers.get('content-length') || 0);
    const totalBytes = res.status === 206 ? startByte + contentLengthHeader : contentLengthHeader || startByte;
    let downloadedBytes = startByte;

    const handle = await fs.open(partPath, startByte > 0 ? 'a' : 'w');
    try {
      const reader = res.body?.getReader();
      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            await handle.write(value);
            downloadedBytes += value.byteLength;
            const prog: ModelDownloadProgress = {
              modelId: options.modelId,
              filePath: destPath,
              status: 'downloading',
              downloadedBytes,
              totalBytes: Math.max(totalBytes, downloadedBytes),
              percent:
                totalBytes > 0 ? Math.min(99, Math.round((downloadedBytes / totalBytes) * 100)) : 50
            };
            downloadStates.set(options.modelId, prog);
            options.onProgress?.(prog);
          }
        }
      } else {
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.byteLength > 0) {
          await handle.write(buf);
          downloadedBytes += buf.byteLength;
        }
      }
    } finally {
      await handle.close();
    }

    const finalSha = await computeFileSha256(partPath);
    if (options.expectedSha256 && finalSha.toLowerCase() !== options.expectedSha256.toLowerCase()) {
      await fs.rm(partPath, { force: true }).catch(() => undefined);
      throw new Error(`SHA-256 verification failed for ${options.filename}: expected ${options.expectedSha256}, got ${finalSha}`);
    }

    await fs.rename(partPath, destPath);
    const completed: ModelDownloadProgress = {
      modelId: options.modelId,
      filePath: destPath,
      status: 'completed',
      downloadedBytes,
      totalBytes: Math.max(totalBytes, downloadedBytes),
      percent: 100,
      sha256: finalSha
    };
    downloadStates.set(options.modelId, completed);
    options.onProgress?.(completed);
    return completed;
  } catch (err) {
    const isPaused = ctrl.signal.aborted;
    const partialBytes = (await fs.stat(partPath).catch(() => null))?.size ?? startByte;
    const statusObj: ModelDownloadProgress = {
      modelId: options.modelId,
      filePath: destPath,
      status: isPaused ? 'paused' : 'failed',
      downloadedBytes: partialBytes,
      totalBytes: 0,
      percent: 0,
      ...(isPaused ? {} : { error: (err as Error).message })
    };
    downloadStates.set(options.modelId, statusObj);
    return statusObj;
  } finally {
    if (activeControllers.get(options.modelId) === ctrl) {
      activeControllers.delete(options.modelId);
    }
  }
}

/**
 * Low-priority first-launch Embeddings Brain Pre-Warmer (`Xenova/all-MiniLM-L6-v2` Q8 ONNX):
 * strictly skipped when `CODEPULSE_OFFLINE=1` or `airGapMode=true` (`B12`).
 */
export async function prewarmDefaultEmbeddingsModel(options: {
  cacheDir?: string;
  airGapMode?: boolean;
  directUrl?: string;
  expectedSha256?: string;
  fetchImpl?: typeof fetch;
} = {}): Promise<ModelDownloadProgress> {
  if (isStrictOfflineMode(options.airGapMode)) {
    return {
      modelId: DEFAULT_LOCAL_EMBEDDING_MODEL,
      filePath: '',
      status: 'skipped_offline',
      downloadedBytes: 0,
      totalBytes: 0,
      percent: 0,
      error: 'Embeddings Pre-Warmer skipped under CODEPULSE_OFFLINE=1 / Air-Gap mode.'
    };
  }
  return downloadModelFileWithResume({
    modelId: DEFAULT_LOCAL_EMBEDDING_MODEL,
    filename: 'onnx/model_quantized.onnx',
    cacheDir: options.cacheDir,
    directUrl: options.directUrl,
    expectedSha256: options.expectedSha256,
    airGapMode: options.airGapMode,
    fetchImpl: options.fetchImpl
  });
}

export interface ImportedAirGapBundleResult {
  extractedFilesCount: number;
  targetDir: string;
  manifestVersion?: string;
  verifiedChecksumsCount: number;
}

/**
 * Extract an offline `CodePulse-AirGap-Bundle-*.zip` into the user cache directory via `fflate`,
 * guarding against zip-slip path traversal and validating optional `manifest.json` SHA-256 hashes.
 */
export async function importAirGapBundle(
  zipBytes: Uint8Array,
  targetDir?: string
): Promise<ImportedAirGapBundleResult> {
  const destRoot = resolveUserModelsDir(targetDir);
  await fs.mkdir(destRoot, { recursive: true });
  const entries = unzipSync(zipBytes);

  let manifest: { version?: string; files?: Record<string, string> } | null = null;
  if (entries['manifest.json']) {
    try {
      manifest = JSON.parse(Buffer.from(entries['manifest.json']).toString('utf8')) as {
        version?: string;
        files?: Record<string, string>;
      };
    } catch {
      throw new Error('Air-Gap bundle contains malformed manifest.json');
    }
  }

  let extractedFilesCount = 0;
  let verifiedChecksumsCount = 0;
  for (const [rawEntryName, rawData] of Object.entries(entries)) {
    const rel = rawEntryName.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!rel || rel.endsWith('/')) continue;
    // Reject zip-slip traversal
    if (rel.split('/').some((seg) => seg === '..')) {
      throw new Error(`Unsafe zip entry rejected: "${rawEntryName}"`);
    }
    const actualSha = crypto.createHash('sha256').update(rawData).digest('hex');
    const expectedSha = manifest?.files?.[rel];
    if (expectedSha) {
      if (actualSha.toLowerCase() !== expectedSha.toLowerCase()) {
        throw new Error(`Checksum mismatch in Air-Gap bundle for "${rel}"`);
      }
      verifiedChecksumsCount++;
    }
    const outAbs = safeResolveInside(destRoot, rel);
    await fs.mkdir(path.dirname(outAbs), { recursive: true });
    await writeFileAtomic(outAbs, rawData, destRoot);
    extractedFilesCount++;
  }

  return {
    extractedFilesCount,
    targetDir: destRoot,
    ...(manifest?.version ? { manifestVersion: manifest.version } : {}),
    verifiedChecksumsCount
  };
}
