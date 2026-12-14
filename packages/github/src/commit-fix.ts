import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  isProtectedBranchName,
  maskSecrets,
  resolveSafeDirectory,
  runCommand,
  safeResolveInside,
  writeFileAtomic
} from '@codepulse-oss/core';
import { buildGitAuthArgs } from './repo-cache.js';

export interface GuardedCommitFixOptions {
  repoPath: string;
  headRef: string;
  defaultBranch?: string;
  findingId: string;
  commitMessage?: string;
  optInPush: boolean;
  remoteName?: string;
}

export interface GuardedCommitFixResult {
  allowed: boolean;
  committed: boolean;
  pushed: boolean;
  commitSha?: string;
  reason: string;
}

const PROTECTED_BRANCHES = new Set(['main', 'master', 'production', 'prod', 'release']);
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9/_.-]{0,119}$/;
const SAFE_REMOTE_RE = /^[A-Za-z0-9._-]{1,64}$/;

function validateSafeGitBranch(ref: string): string {
  const clean = ref.trim().replace(/^refs\/heads\//, '').replace(/^origin\//, '');
  if (!clean || clean.startsWith('-') || clean.includes('..') || !SAFE_BRANCH_RE.test(clean)) {
    throw new Error(`Rejected unsafe git branch ref "${ref}".`);
  }
  return clean;
}

/**
 * Guarded `/commit-fix`: refuses protected branches (`main`/`master`),
 * requires explicit `optInPush: true`, and pushes ONLY to an active PR head branch.
 */
export async function pushGuardedCommitFixToPrBranch(
  options: GuardedCommitFixOptions
): Promise<GuardedCommitFixResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const head = options.headRef.trim();
  const def = (options.defaultBranch ?? 'main').trim();
  const remoteName = (options.remoteName ?? 'origin').trim();

  if (!head || !SAFE_BRANCH_RE.test(head) || head.startsWith('-') || head.includes('..')) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: `Blocked guarded /commit-fix: invalid git branch "${head}".`
    };
  }
  if (!SAFE_REMOTE_RE.test(remoteName) || remoteName.startsWith('-')) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: `Blocked guarded /commit-fix: invalid git remote "${remoteName}".`
    };
  }
  if (PROTECTED_BRANCHES.has(head.toLowerCase()) || head === def) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: `Blocked guarded /commit-fix: refusing to commit or push to protected branch "${head}".`
    };
  }

  if (!options.optInPush) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: 'Guarded /commit-fix requires explicit opt-in (`optInPush: true`).'
    };
  }

  const statusRes = await runCommand('git', ['status', '--porcelain'], { cwd: safeRoot });
  if (!statusRes.stdout.trim()) {
    return {
      allowed: true,
      committed: false,
      pushed: false,
      reason: 'No uncommitted fix diff present to commit.'
    };
  }

  const checkoutRes = await runCommand('git', ['checkout', head], { cwd: safeRoot });
  if (checkoutRes.exitCode !== 0) {
    return {
      allowed: true,
      committed: false,
      pushed: false,
      reason: maskSecrets(`git checkout "${head}" failed: ${checkoutRes.stderr || checkoutRes.stdout}`)
    };
  }
  const changedPaths = statusRes.stdout
    .split(/\r?\n/)
    .map((l) => l.slice(3).trim())
    .filter((p) => Boolean(p) && !p.startsWith('-'));
  if (changedPaths.length > 0) {
    await runCommand('git', ['add', '--', ...changedPaths], { cwd: safeRoot });
  } else {
    await runCommand('git', ['add', '-u'], { cwd: safeRoot });
  }
  const msg = options.commitMessage ?? `fix(codepulse): resolve finding ${options.findingId}`;
  const commitRes = await runCommand('git', ['commit', '-m', msg], { cwd: safeRoot });
  if (commitRes.exitCode !== 0) {
    return {
      allowed: true,
      committed: false,
      pushed: false,
      reason: maskSecrets(`git commit failed: ${commitRes.stderr || commitRes.stdout}`)
    };
  }

  const shaRes = await runCommand('git', ['rev-parse', '--short', 'HEAD'], { cwd: safeRoot });
  const authArgs = buildGitAuthArgs(process.env.GITHUB_TOKEN);
  const pushRes = await runCommand('git', [...authArgs, 'push', remoteName, `HEAD:refs/heads/${head}`], {
    cwd: safeRoot
  });
  if (pushRes.exitCode !== 0) {
    return {
      allowed: true,
      committed: true,
      pushed: false,
      commitSha: shaRes.stdout.trim(),
      reason: maskSecrets(`Committed ${shaRes.stdout.trim()}, push failed: ${pushRes.stderr || pushRes.stdout}`)
    };
  }

  return {
    allowed: true,
    committed: true,
    pushed: true,
    commitSha: shaRes.stdout.trim(),
    reason: `Committed and pushed verified fix (${shaRes.stdout.trim()}) to PR branch "${head}".`
  };
}

export interface AtomicBatchPrCommitOptions {
  repoPath: string;
  headRef: string;
  defaultBranch?: string;
  modifiedFiles: Array<{ file: string; content: string }>;
  commitMessage: string;
  humanConfirmed: boolean;
  token?: string;
  remoteName?: string;
  skipRemotePush?: boolean;
}

export interface AtomicBatchPrCommitResult {
  allowed: boolean;
  committed: boolean;
  pushed: boolean;
  prevHeadSha?: string;
  commitSha?: string;
  shortSha?: string;
  reason: string;
}

/**
 * Atomically commit & push a human-confirmed batch PR auto-fix inside an isolated worktree
 * checked out at the PR's head branch — refusing protected branches (`main`/`master`/`prod`/`release`).
 */
export async function commitAndPushBatchPrFix(
  options: AtomicBatchPrCommitOptions
): Promise<AtomicBatchPrCommitResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const cleanHead = validateSafeGitBranch(options.headRef);
  const def = (options.defaultBranch ?? 'main').trim();
  const remoteName = (options.remoteName ?? 'origin').trim();
  if (!SAFE_REMOTE_RE.test(remoteName) || remoteName.startsWith('-')) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: `Blocked atomic PR commit: invalid remote name "${remoteName}".`
    };
  }

  if (!cleanHead || isProtectedBranchName(cleanHead, def)) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: `Blocked atomic PR commit: refusing to commit or push to protected branch "${cleanHead || options.headRef}".`
    };
  }
  if (!options.humanConfirmed) {
    return {
      allowed: false,
      committed: false,
      pushed: false,
      reason: 'Atomic PR commit requires explicit confirmation (`humanConfirmed: true`).'
    };
  }
  if (options.modifiedFiles.length === 0) {
    return {
      allowed: true,
      committed: false,
      pushed: false,
      reason: 'No modified files in batch auto-fix to commit.'
    };
  }

  const authArgs = buildGitAuthArgs(options.token);
  if (!options.skipRemotePush) {
    await runCommand('git', [...authArgs, 'fetch', remoteName, cleanHead], {
      cwd: safeRoot,
      timeoutMs: 45_000
    }).catch(() => undefined);
  }

  // Check if the main repo currently has `cleanHead` checked out directly
  const curBranchRes = await runCommand('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: safeRoot });
  const mainCheckedOutBranch = curBranchRes.stdout.trim();

  if (mainCheckedOutBranch === cleanHead) {
    const dirtyCheck = await runCommand('git', ['status', '--porcelain'], { cwd: safeRoot });
    if (dirtyCheck.stdout.trim()) {
      return {
        allowed: false,
        committed: false,
        pushed: false,
        reason: `Local working tree on branch "${cleanHead}" has uncommitted changes. Commit or stash local edits before pushing batch PR fixes.`
      };
    }
    const prevShaRes = await runCommand('git', ['rev-parse', 'HEAD'], { cwd: safeRoot });
    const prevHeadSha = prevShaRes.stdout.trim();

    for (const mf of options.modifiedFiles) {
      const abs = safeResolveInside(safeRoot, mf.file);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await writeFileAtomic(abs, mf.content, safeRoot);
    }
    await runCommand('git', ['add', '--', ...options.modifiedFiles.map((m) => m.file)], { cwd: safeRoot });
    const commitRes = await runCommand('git', ['commit', '-m', options.commitMessage], { cwd: safeRoot });
    if (commitRes.exitCode !== 0) {
      return {
        allowed: true,
        committed: false,
        pushed: false,
        reason: maskSecrets(`git commit failed: ${commitRes.stderr || commitRes.stdout}`)
      };
    }
    const fullSha = (await runCommand('git', ['rev-parse', 'HEAD'], { cwd: safeRoot })).stdout.trim();
    const shortSha = fullSha.slice(0, 7);
    if (options.skipRemotePush) {
      return {
        allowed: true,
        committed: true,
        pushed: false,
        prevHeadSha,
        commitSha: fullSha,
        shortSha,
        reason: `Committed verified batch fix (${shortSha}) locally on "${cleanHead}".`
      };
    }
    const pushRes = await runCommand('git', [...authArgs, 'push', remoteName, `HEAD:refs/heads/${cleanHead}`], {
      cwd: safeRoot,
      timeoutMs: 60_000
    });
    return {
      allowed: true,
      committed: true,
      pushed: pushRes.exitCode === 0,
      prevHeadSha,
      commitSha: fullSha,
      shortSha,
      reason:
        pushRes.exitCode === 0
          ? `Committed & pushed verified batch fix (${shortSha}) to "${cleanHead}".`
          : maskSecrets(`Committed ${shortSha}, push failed: ${pushRes.stderr || pushRes.stdout}`)
    };
  }

  // Managed clone / detached / different local branch: commit cleanly inside a temporary worktree
  const shortId = crypto.randomBytes(4).toString('hex');
  const tempBranch = `codepulse/push-${shortId}`;
  const wtRoot = path.join(safeRoot, '.codepulse', 'worktrees');
  const wtPath = safeResolveInside(wtRoot, `push-${shortId}`);
  await fs.mkdir(wtRoot, { recursive: true });

  let baseTarget = `${remoteName}/${cleanHead}`;
  const verifyRemoteRef = await runCommand('git', ['rev-parse', '--verify', baseTarget], { cwd: safeRoot });
  if (verifyRemoteRef.exitCode !== 0) {
    const verifyLocalBranch = await runCommand('git', ['rev-parse', '--verify', cleanHead], { cwd: safeRoot });
    baseTarget = verifyLocalBranch.exitCode === 0 ? cleanHead : 'HEAD';
  }

  const wtAdd = await runCommand('git', ['worktree', 'add', '-b', tempBranch, wtPath, baseTarget], {
    cwd: safeRoot,
    timeoutMs: 30_000
  });
  if (wtAdd.exitCode !== 0) {
    return {
      allowed: true,
      committed: false,
      pushed: false,
      reason: maskSecrets(`Failed to prepare PR branch worktree: ${wtAdd.stderr || wtAdd.stdout}`)
    };
  }

  try {
    const prevHeadSha = (await runCommand('git', ['rev-parse', 'HEAD'], { cwd: wtPath })).stdout.trim();
    for (const mf of options.modifiedFiles) {
      const abs = safeResolveInside(wtPath, mf.file);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await writeFileAtomic(abs, mf.content, wtPath);
    }
    await runCommand('git', ['add', '--', ...options.modifiedFiles.map((m) => m.file)], { cwd: wtPath });
    const commitRes = await runCommand('git', ['commit', '-m', options.commitMessage], { cwd: wtPath });
    if (commitRes.exitCode !== 0) {
      return {
        allowed: true,
        committed: false,
        pushed: false,
        reason: maskSecrets(`git commit failed: ${commitRes.stderr || commitRes.stdout}`)
      };
    }
    const fullSha = (await runCommand('git', ['rev-parse', 'HEAD'], { cwd: wtPath })).stdout.trim();
    const shortSha = fullSha.slice(0, 7);

    // Update local branch ref if present when skipRemotePush is used
    if (options.skipRemotePush) {
      await runCommand('git', ['branch', '-f', cleanHead, fullSha], { cwd: safeRoot }).catch(() => undefined);
      return {
        allowed: true,
        committed: true,
        pushed: false,
        prevHeadSha,
        commitSha: fullSha,
        shortSha,
        reason: `Committed verified batch fix (${shortSha}) locally to "${cleanHead}".`
      };
    }

    const pushRes = await runCommand('git', [...authArgs, 'push', remoteName, `HEAD:refs/heads/${cleanHead}`], {
      cwd: wtPath,
      timeoutMs: 60_000
    });
    return {
      allowed: true,
      committed: true,
      pushed: pushRes.exitCode === 0,
      prevHeadSha,
      commitSha: fullSha,
      shortSha,
      reason:
        pushRes.exitCode === 0
          ? `Committed & pushed verified batch fix (${shortSha}) to "${cleanHead}".`
          : maskSecrets(`Committed ${shortSha}, push failed: ${pushRes.stderr || pushRes.stdout}`)
    };
  } finally {
    await runCommand('git', ['worktree', 'remove', '--force', wtPath], { cwd: safeRoot, timeoutMs: 15_000 }).catch(
      () => undefined
    );
    await runCommand('git', ['branch', '-D', tempBranch], { cwd: safeRoot, timeoutMs: 10_000 }).catch(() => undefined);
  }
}
