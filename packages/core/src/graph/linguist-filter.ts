import fs from 'node:fs/promises';
import path from 'node:path';
import ignore from 'ignore';
import { isLinguistExcludedPath } from '../indexing/linguist-filter.js';
import {
  IGNORED_WALK_DIRS,
  isIgnoredAssetFile,
  resolveSafeDirectory,
  safeResolveInside,
  toPosixPath,
  yieldEventLoop
} from '../utils/platform.js';
import { EXT_TO_LANGUAGE } from './wasm-pool.js';

export { isLinguistExcludedPath };

export const DEFAULT_IGNORE_DIRS = new Set([
  ...IGNORED_WALK_DIRS,
  '.vercel'
]);

export const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg', '.woff', '.woff2',
  '.ttf', '.eot', '.mp4', '.mp3', '.zip', '.tar', '.gz', '.pdf', '.wasm', '.lock'
]);

export async function loadIgnoreMatcher(repoPath: string): Promise<ReturnType<typeof ignore>> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const ig = ignore();
  for (const filename of ['.gitignore', '.codepulseignore']) {
    try {
      const target = safeResolveInside(safeRoot, filename);
      const content = await fs.readFile(target, 'utf8');
      ig.add(content);
    } catch {
      // Optional ignore file
    }
  }
  return ig;
}

export async function walkIndexableSourceFiles(
  repoPath: string,
  ig: ReturnType<typeof ignore>,
  subDir = ''
): Promise<string[]> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const absDir = subDir ? safeResolveInside(safeRoot, subDir) : safeRoot;
  const entries = await fs.readdir(absDir, { withFileTypes: true });
  const results: string[] = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
    const rel = toPosixPath(subDir ? path.join(subDir, entry.name) : entry.name);
    if (ig.ignores(entry.isDirectory() ? `${rel}/` : rel)) continue;

    if (entry.isDirectory()) {
      results.push(...(await walkIndexableSourceFiles(repoPath, ig, rel)));
    } else if (entry.isFile()) {
      if (isIgnoredAssetFile(entry.name) || isLinguistExcludedPath(rel)) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) continue;
      if (EXT_TO_LANGUAGE[ext] || ext === '.prisma') {
        results.push(rel);
      }
    }
    if ((i + 1) % 30 === 0) {
      await yieldEventLoop();
    }
  }
  return results;
}
