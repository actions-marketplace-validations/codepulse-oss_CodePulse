import fs from 'node:fs/promises';
import { scanSecretsWithRegistry } from '../sast/secret-registry.js';
import type { NormalizedDiagnostic } from '../types/review.js';
import { isLikelyMinifiedContent, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { scanContentForRedosDiagnostics } from './extended-detectors.js';

// Always force pure-JS recheck inside worker threads so nested worker_threads / Java are never spawned
process.env.RECHECK_BACKEND = 'pure';

export interface ScanPoolWorkerTask {
  repoPath: string;
  files: string[];
  maxFileBytes?: number;
}

export interface ScanPoolWorkerResult {
  diagnostics: NormalizedDiagnostic[];
  scannedFiles: number;
}

export default async function scanChunkWorker(task: ScanPoolWorkerTask): Promise<ScanPoolWorkerResult> {
  process.env.RECHECK_BACKEND = 'pure';
  const safeRoot = resolveSafeDirectory(task.repoPath);
  const maxBytes = task.maxFileBytes ?? 400_000;
  const diagnostics: NormalizedDiagnostic[] = [];
  let scannedFiles = 0;

  for (const rel of task.files) {
    const posix = toPosixPath(rel);
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size === 0 || st.size > maxBytes) continue;
      const content = await fs.readFile(abs, 'utf8');
      if (content.includes('\0')) continue;
      if (isLikelyMinifiedContent(content, posix)) continue;
      scannedFiles += 1;
      diagnostics.push(...scanSecretsWithRegistry(posix, content));
      diagnostics.push(...(await scanContentForRedosDiagnostics(posix, content)));
    } catch {
      // ignore unreadable or binary files
    }
  }

  return { diagnostics, scannedFiles };
}
