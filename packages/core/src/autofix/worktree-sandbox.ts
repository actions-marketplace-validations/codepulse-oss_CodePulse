import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { commandExists, parseSafeDeveloperCommand, runCommand } from '../utils/process.js';
import { maskSecrets, safeResolveInside, toPosixPath, writeFileAtomic } from '../utils/platform.js';

export interface PatchSnapshotRecord {
  snapshotId: string;
  file: string;
  createdAt: string;
  originalContent: string;
}

const PROTECTED_FIX_BRANCHES = new Set(['main', 'master', 'prod', 'production', 'release']);

export function isProtectedBranchName(branchRef?: string, defaultBranch = 'main'): boolean {
  const clean = (branchRef || '')
    .trim()
    .replace(/^refs\/heads\//, '')
    .replace(/^origin\//, '');
  const cleanDefault = (defaultBranch || 'main')
    .trim()
    .replace(/^refs\/heads\//, '')
    .replace(/^origin\//, '');
  if (!clean) return true;
  return PROTECTED_FIX_BRANCHES.has(clean.toLowerCase()) || clean.toLowerCase() === cleanDefault.toLowerCase();
}

export async function createPreFixSnapshot(repoPath: string, fileRel: string): Promise<PatchSnapshotRecord> {
  const cleanRel = toPosixPath(fileRel);
  const absFile = safeResolveInside(repoPath, cleanRel);
  const originalContent = await fs.readFile(absFile, 'utf8');
  const snapshotId = `snap-${crypto.randomBytes(6).toString('hex')}`;
  const snapDir = path.join(repoPath, '.codepulse', 'snapshots');
  await fs.mkdir(snapDir, { recursive: true });
  const record: PatchSnapshotRecord = {
    snapshotId,
    file: cleanRel,
    createdAt: new Date().toISOString(),
    originalContent
  };
  await writeFileAtomic(safeResolveInside(snapDir, `${snapshotId}.json`), JSON.stringify(record), snapDir);
  return record;
}

export async function restorePreFixSnapshot(
  repoPath: string,
  snapshotId: string
): Promise<{ restoredFile: string; snapshotId: string }> {
  if (!/^snap-[0-9a-f]{12}$/i.test(snapshotId)) {
    throw new Error('Invalid snapshot ID.');
  }
  const snapDir = path.resolve(repoPath, '.codepulse', 'snapshots');
  const safeName = `${path.basename(snapshotId)}.json`;
  const snapFile = path.resolve(snapDir, safeName);
  if (!snapFile.startsWith(snapDir + path.sep)) {
    throw new Error('Snapshot path escapes snapshots directory.');
  }
  const record = JSON.parse(await fs.readFile(snapFile, 'utf8')) as PatchSnapshotRecord;
  const targetAbs = safeResolveInside(repoPath, record.file);
  await writeFileAtomic(targetAbs, record.originalContent, repoPath);
  return { restoredFile: record.file, snapshotId };
}

export async function createIsolatedWorktree(
  repoPath: string,
  prefix = 'fix',
  startRef?: string
): Promise<{ shortId: string; branchName: string; worktreePath: string }> {
  const shortId = crypto.randomBytes(4).toString('hex');
  const branchName = `codepulse/${prefix}-${shortId}`;
  const worktreesRoot = path.join(repoPath, '.codepulse', 'worktrees');
  const worktreePath = safeResolveInside(worktreesRoot, `${prefix}-${shortId}`);
  await fs.mkdir(worktreesRoot, { recursive: true });
  await runCommand('git', ['worktree', 'prune'], { cwd: repoPath, timeoutMs: 10_000 }).catch(() => undefined);
  await fs.rm(worktreePath, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
  await runCommand('git', ['branch', '-D', branchName], { cwd: repoPath, timeoutMs: 10_000 }).catch(() => undefined);

  const args = startRef
    ? ['worktree', 'add', '-b', branchName, worktreePath, startRef]
    : ['worktree', 'add', '-b', branchName, worktreePath];
  const wtAdd = await runCommand('git', args, { cwd: repoPath, timeoutMs: 30_000 });
  if (wtAdd.exitCode !== 0) {
    throw new Error(`Failed to create isolated git worktree: ${wtAdd.stderr || wtAdd.stdout}`);
  }
  return { shortId, branchName, worktreePath };
}

export async function removeIsolatedWorktree(
  repoPath: string,
  worktreePath: string,
  branchName: string
): Promise<void> {
  await runCommand('git', ['worktree', 'remove', '--force', worktreePath], {
    cwd: repoPath,
    timeoutMs: 15_000
  }).catch(() => undefined);
  await fs.rm(worktreePath, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
  await runCommand('git', ['worktree', 'prune'], { cwd: repoPath, timeoutMs: 10_000 }).catch(() => undefined);
  await runCommand('git', ['branch', '-D', branchName], { cwd: repoPath, timeoutMs: 10_000 }).catch(() => undefined);
}

export async function runWorktreeValidation(
  worktreePath: string,
  customCommand?: string[]
): Promise<{ passed: boolean; output: string }> {
  if (customCommand && customCommand.length > 0) {
    const parsed = parseSafeDeveloperCommand(customCommand.join(' '));
    const res = await runCommand(parsed.executable, parsed.args, { cwd: worktreePath, timeoutMs: 90_000 });
    return {
      passed: res.exitCode === 0,
      output: maskSecrets(`${res.stdout}\n${res.stderr}`.trim().slice(0, 8000))
    };
  }

  const outputs: string[] = [];
  let passed = true;

  try {
    await fs.access(path.join(worktreePath, 'tsconfig.json'));
    if (await commandExists('tsc')) {
      const tscRes = await runCommand('tsc', ['--noEmit', '--pretty', 'false'], {
        cwd: worktreePath,
        timeoutMs: 60_000
      });
      outputs.push(`[tsc] exit=${tscRes.exitCode}\n${tscRes.stdout}`);
      if (tscRes.exitCode !== 0) passed = false;
    }
  } catch {
    // No tsconfig.json
  }

  try {
    const pkgRaw = await fs.readFile(path.join(worktreePath, 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as { scripts?: Record<string, string> };
    if (pkg.scripts?.test && !pkg.scripts.test.includes('no test specified')) {
      const testRes = await runCommand('npm', ['test'], { cwd: worktreePath, timeoutMs: 90_000 });
      outputs.push(`[npm test] exit=${testRes.exitCode}\n${testRes.stdout}\n${testRes.stderr}`);
      if (testRes.exitCode !== 0) passed = false;
    }
  } catch {
    // No package.json test script
  }

  return {
    passed,
    output: maskSecrets(outputs.join('\n').trim().slice(0, 8000)) || 'No test runner configured; syntax untouched.'
  };
}
