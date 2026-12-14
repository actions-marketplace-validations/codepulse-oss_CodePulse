import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import type { ByokAiClient } from '../ai/provider.js';
import type { CodePulseDatabase, PatchAttemptRecord } from '../db/database.js';
import { detectRepoFormattingStyle } from '../sast/oxlint-runner.js';
import { runCommand } from '../utils/process.js';
import { maskSecrets, safeResolveInside, toPosixPath, writeFileAtomic } from '../utils/platform.js';
import {
  applySearchReplaceBlocks,
  applySurgicalSpanEdits,
  formatPatchedSource,
  parseSearchReplaceBlocks,
  verifyProposedPatchDiff,
  type FixReviewVerdict,
  type SearchReplaceBlock,
  type SurgicalSpanEdit
} from './patch-applier.js';
import {
  createIsolatedWorktree,
  createPreFixSnapshot,
  isProtectedBranchName,
  removeIsolatedWorktree,
  restorePreFixSnapshot,
  runWorktreeValidation,
  type PatchSnapshotRecord
} from './worktree-sandbox.js';

export * from './patch-applier.js';
export * from './worktree-sandbox.js';
export * from './auto-split-exec.js';

export interface AutoFixRequest {
  repoId: string;
  repoPath: string;
  findingId: string;
  optIn?: boolean;
  validationCommand?: string[];
  aiClient?: ByokAiClient;
  keepWorktree?: boolean;
  selectedHunkIndices?: number[];
  manualPatchedContent?: string;
  snippetStartLine?: number;
  snippetEndLine?: number;
}

export async function runControlledAutoFix(
  db: CodePulseDatabase,
  req: AutoFixRequest
): Promise<PatchAttemptRecord> {
  const repo = db.getRepo(req.repoId);
  if (!repo) throw new Error(`Repository not found: ${req.repoId}`);
  const envEnabled = process.env.CODEPULSE_AUTOFIX_ENABLED === 'true';
  if (!repo.autofixEnabled && !req.optIn && !envEnabled) {
    throw new Error(
      'Controlled Auto-Fix is disabled by default. Enable autofix on the repository or pass explicit optIn: true.'
    );
  }

  const finding = db.getFinding(req.findingId);
  if (!finding) throw new Error(`Finding not found: ${req.findingId}`);

  const targetFileRel = toPosixPath(finding.file);
  const sourceFileAbs = safeResolveInside(req.repoPath, targetFileRel);
  const originalContent = await fs.readFile(sourceFileAbs, 'utf8');
  if (req.manualPatchedContent !== undefined) {
    if (req.manualPatchedContent.includes('[REDACTED') && !originalContent.includes('[REDACTED')) {
      throw new Error('Refusing to apply manual patch containing [REDACTED] placeholder tokens.');
    }
  }

  const { shortId, branchName, worktreePath } = await createIsolatedWorktree(req.repoPath, 'fix');

  try {
    const targetFileAbs = safeResolveInside(worktreePath, targetFileRel);
    await fs.mkdir(path.dirname(targetFileAbs), { recursive: true });
    await fs.writeFile(targetFileAbs, originalContent, 'utf8');

    const fmtProfile = await detectRepoFormattingStyle(req.repoPath);
    let patchedContent: string | null = null;
    if (req.manualPatchedContent !== undefined) {
      if (
        typeof req.snippetStartLine === 'number' &&
        typeof req.snippetEndLine === 'number' &&
        req.snippetStartLine >= 1 &&
        req.snippetEndLine >= req.snippetStartLine - 1
      ) {
        const eol = originalContent.includes('\r\n') ? '\r\n' : '\n';
        const origLines = originalContent.split(/\r?\n/);
        const sStart = Math.max(1, Math.min(origLines.length + 1, Math.floor(req.snippetStartLine)));
        const sEnd = Math.max(sStart - 1, Math.min(origLines.length, Math.floor(req.snippetEndLine)));
        const editedLines = req.manualPatchedContent.split(/\r?\n/);
        const merged = [...origLines.slice(0, sStart - 1), ...editedLines, ...origLines.slice(sEnd)].join(eol);
        if (merged !== originalContent) patchedContent = merged;
      } else if (req.manualPatchedContent && req.manualPatchedContent !== originalContent) {
        patchedContent = req.manualPatchedContent;
      }
    } else if (req.aiClient?.isConfigured()) {
      const quoteHint = fmtProfile.singleQuote ? 'single quotes' : 'double quotes';
      const semiHint = fmtProfile.semi ? 'semicolons' : 'no semicolons';
      const aiRes = await req.aiClient.complete({
        systemPrompt: `You are fixing a verified code finding safely using surgical SEARCH/REPLACE blocks.
Follow repo style (${fmtProfile.tool}: ${fmtProfile.tabWidth}-space indent, ${quoteHint}, ${semiHint}).
Required output format (one or more blocks):
<<<<<<< SEARCH
exact existing lines from the file
=======
minimal replacement lines
>>>>>>> REPLACE`,
        userPrompt: JSON.stringify({
          finding: {
            title: finding.title,
            body: finding.body,
            line_start: finding.line_start,
            line_end: finding.line_end,
            recommendation: finding.recommendation,
            patch_suggestion: finding.patch_suggestion
          },
          file_content: originalContent
        }),
        temperature: 0.05
      });
      const rawAiText = aiRes.text.trim();
      const blocks = parseSearchReplaceBlocks(rawAiText);
      if (blocks.length > 0) {
        const applied = applySearchReplaceBlocks(originalContent, blocks, req.selectedHunkIndices);
        if (applied.appliedCount > 0 && applied.updatedContent !== originalContent) {
          patchedContent = applied.updatedContent;
        }
      } else {
        const fencedMatch = /^```[A-Za-z0-9_-]*\r?\n([\s\S]*?)\r?\n```\s*$/.exec(rawAiText);
        if (fencedMatch?.[1] && fencedMatch[1] !== originalContent) {
          patchedContent = fencedMatch[1];
        }
      }
    } else if (finding.patch_suggestion && !finding.patch_suggestion.startsWith('---')) {
      const blocks = parseSearchReplaceBlocks(finding.patch_suggestion);
      if (blocks.length > 0) {
        const applied = applySearchReplaceBlocks(originalContent, blocks, req.selectedHunkIndices);
        if (applied.appliedCount > 0 && applied.updatedContent !== originalContent) {
          patchedContent = applied.updatedContent;
        }
      } else {
        const lines = originalContent.split(/\r?\n/);
        const safeStart = Math.max(1, finding.line_start);
        const safeEnd = Math.max(safeStart, finding.line_end);
        const before = lines.slice(0, safeStart - 1);
        const after = lines.slice(safeEnd);
        const replacementLines = finding.patch_suggestion.split(/\r?\n/);
        patchedContent = [...before, ...replacementLines, ...after].join('\n');
      }
    }

    if (!patchedContent) {
      throw new Error('Could not synthesize a deterministic or AI patch for this finding.');
    }

    patchedContent = await formatPatchedSource(targetFileRel, patchedContent, fmtProfile);

    const fixReview = verifyProposedPatchDiff(originalContent, patchedContent, targetFileRel);
    if (!fixReview.ok) {
      throw new Error(`Patch rejected by fix-review verifier: ${fixReview.reasons.join('; ')}`);
    }

    await writeFileAtomic(targetFileAbs, patchedContent, worktreePath);

    const { passed, output } = await runWorktreeValidation(worktreePath, req.validationCommand);

    await runCommand('git', ['add', '-N', targetFileRel], { cwd: worktreePath, timeoutMs: 10_000 }).catch(() => undefined);
    const diffRes = await runCommand('git', ['diff', '--unified=3'], { cwd: worktreePath, timeoutMs: 15_000 });
    const diffPatch = maskSecrets(diffRes.stdout);

    db.updateFindingStatus(finding.id, 'uncertain');

    return db.savePatchAttempt({
      id: `patch-${shortId}`,
      findingId: finding.id,
      repoId: req.repoId,
      worktreePath,
      branchName,
      diffPatch,
      checksPassed: passed,
      checksOutput: output,
      status: 'uncertain',
      prUrl: null
    });
  } finally {
    if (!req.keepWorktree) {
      await removeIsolatedWorktree(req.repoPath, worktreePath, branchName);
    }
  }
}

export interface BatchPrAutoFixRequest {
  repoId: string;
  repoPath: string;
  jobId: string;
  findingIds?: string[];
  mode?: 'blockers' | 'selected';
  headRef?: string;
  defaultBranch?: string;
  isForkReadOnly?: boolean;
  optIn?: boolean;
  validationCommand?: string[];
  aiClient?: ByokAiClient;
}

export interface SkippedBatchFinding {
  findingId: string;
  file: string;
  reason: string;
}

export interface BatchPrAutoFixManifest {
  batchId: string;
  repoId: string;
  jobId: string;
  headRef: string;
  baseSha: string;
  totalFixed: number;
  fixedFindingIds: string[];
  skippedFindings: SkippedBatchFinding[];
  modifiedFiles: Array<{ file: string; content: string }>;
  unifiedDiff: string;
  checksPassed: boolean;
  checksOutput: string;
  preFixSnapshots: PatchSnapshotRecord[];
  createdAt: string;
}

export async function loadSavedBatchAutoFix(repoPath: string, batchId: string): Promise<BatchPrAutoFixManifest> {
  if (!/^batch-[0-9a-f]{10}$/i.test(batchId)) {
    throw new Error('Invalid batch autofix ID.');
  }
  const snapDir = path.resolve(repoPath, '.codepulse', 'snapshots');
  const safeName = `${path.basename(batchId)}.json`;
  const manifestPath = path.resolve(snapDir, safeName);
  if (!manifestPath.startsWith(snapDir + path.sep)) {
    throw new Error('Batch autofix manifest path escapes snapshots directory.');
  }
  return JSON.parse(await fs.readFile(manifestPath, 'utf8')) as BatchPrAutoFixManifest;
}

export async function runBatchPrAutoFix(
  db: CodePulseDatabase,
  req: BatchPrAutoFixRequest
): Promise<BatchPrAutoFixManifest> {
  const repo = db.getRepo(req.repoId);
  if (!repo) throw new Error(`Repository not found: ${req.repoId}`);
  const envEnabled = process.env.CODEPULSE_AUTOFIX_ENABLED === 'true';
  if (!repo.autofixEnabled && !req.optIn && !envEnabled) {
    throw new Error('Batch PR Auto-Fix requires explicit optIn: true or repository autofixEnabled.');
  }
  if (req.isForkReadOnly) {
    throw new Error('Cannot auto-fix & push: Pull Request originates from a read-only external fork without maintainer push access.');
  }
  const effectiveDefault = req.defaultBranch || repo.defaultBranch || 'main';
  const cleanHead = (req.headRef || '').trim();
  if (cleanHead && isProtectedBranchName(cleanHead, effectiveDefault)) {
    throw new Error(`Refusing batch PR Auto-Fix on protected branch "${cleanHead}". Switch to a non-protected PR head branch.`);
  }

  const jobFindings = db.getFindingsByJob(req.jobId);
  const selectedMode = req.mode ?? (req.findingIds?.length ? 'selected' : 'blockers');
  const allowIds = req.findingIds?.length ? new Set(req.findingIds) : null;

  let candidates = jobFindings.filter((f) => {
    if (f.status === 'verified_fixed' || f.status === 'dismissed' || f.status === 'ignored') return false;
    if (selectedMode === 'selected' && allowIds) return allowIds.has(f.id);
    return f.severity === 'critical' || f.severity === 'high';
  });
  if (candidates.length === 0 && selectedMode === 'blockers') {
    candidates = jobFindings.filter(
      (f) => f.status !== 'verified_fixed' && f.status !== 'dismissed' && Boolean(f.patch_suggestion)
    );
  }
  if (candidates.length === 0) {
    throw new Error('No eligible open PR blockers or patchable findings found in this job.');
  }

  const shortId = crypto.randomBytes(5).toString('hex');
  const batchId = `batch-${shortId}`;
  const branchName = `codepulse/batch-${shortId}`;
  const worktreesRoot = path.join(req.repoPath, '.codepulse', 'worktrees');
  const worktreePath = safeResolveInside(worktreesRoot, `batch-${shortId}`);
  await fs.mkdir(worktreesRoot, { recursive: true });

  const startRef = cleanHead || 'HEAD';
  let wtAdd = await runCommand('git', ['worktree', 'add', '-b', branchName, worktreePath, startRef], {
    cwd: req.repoPath,
    timeoutMs: 30_000
  });
  if (wtAdd.exitCode !== 0 && cleanHead && !cleanHead.startsWith('origin/')) {
    wtAdd = await runCommand('git', ['worktree', 'add', '-b', branchName, worktreePath, `origin/${cleanHead}`], {
      cwd: req.repoPath,
      timeoutMs: 30_000
    });
  }
  if (wtAdd.exitCode !== 0) {
    wtAdd = await runCommand('git', ['worktree', 'add', '-b', branchName, worktreePath], {
      cwd: req.repoPath,
      timeoutMs: 30_000
    });
  }
  if (wtAdd.exitCode !== 0) {
    throw new Error(`Failed to create isolated batch PR worktree: ${wtAdd.stderr || wtAdd.stdout}`);
  }

  try {
    const headShaRes = await runCommand('git', ['rev-parse', 'HEAD'], { cwd: worktreePath, timeoutMs: 10_000 });
    const baseSha = headShaRes.stdout.trim();
    const fmtProfile = await detectRepoFormattingStyle(req.repoPath);

    const byFile = new Map<string, typeof candidates>();
    for (const f of candidates) {
      const rel = toPosixPath(f.file);
      const arr = byFile.get(rel) ?? [];
      arr.push(f);
      byFile.set(rel, arr);
    }
    for (const arr of byFile.values()) {
      arr.sort((a, b) => b.line_start - a.line_start || b.line_end - a.line_end);
    }

    const fixedFindingIds: string[] = [];
    const skippedFindings: SkippedBatchFinding[] = [];
    const preFixSnapshots: PatchSnapshotRecord[] = [];
    const touchedFiles = new Set<string>();
    let lastChecksPassed = true;
    let lastChecksOutput = 'All verified patches passed worktree validation.';

    for (const [fileRel, fileFindings] of byFile.entries()) {
      const wtFileAbs = safeResolveInside(worktreePath, fileRel);
      let currentContent: string;
      try {
        currentContent = await fs.readFile(wtFileAbs, 'utf8');
      } catch {
        try {
          currentContent = await fs.readFile(safeResolveInside(req.repoPath, fileRel), 'utf8');
          await fs.mkdir(path.dirname(wtFileAbs), { recursive: true });
          await fs.writeFile(wtFileAbs, currentContent, 'utf8');
        } catch {
          for (const f of fileFindings) {
            skippedFindings.push({ findingId: f.id, file: fileRel, reason: 'Target file not found in PR worktree' });
          }
          continue;
        }
      }

      const snap = await createPreFixSnapshot(req.repoPath, fileRel).catch(() => ({
        snapshotId: `snap-${crypto.randomBytes(6).toString('hex')}`,
        file: fileRel,
        createdAt: new Date().toISOString(),
        originalContent: currentContent
      }));
      preFixSnapshots.push(snap);

      for (const finding of fileFindings) {
        const beforeThisPatch = currentContent;
        let nextContent: string | null = null;

        if (finding.patch_suggestion && !finding.patch_suggestion.startsWith('---')) {
          const cleanSug = finding.patch_suggestion
            .replace(/^```(?:suggestion|diff|[a-z0-9_-]+)?\s*\r?\n?/i, '')
            .replace(/\r?\n?```\s*$/i, '');
          const blocks = parseSearchReplaceBlocks(cleanSug);
          if (blocks.length > 0) {
            const applied = applySearchReplaceBlocks(beforeThisPatch, blocks);
            if (applied.appliedCount > 0 && applied.updatedContent !== beforeThisPatch) {
              nextContent = applied.updatedContent;
            }
          } else if (!cleanSug.startsWith('@@ ')) {
            const lines = beforeThisPatch.split(/\r?\n/);
            if (finding.line_start >= 1 && finding.line_end <= lines.length) {
              const before = lines.slice(0, finding.line_start - 1);
              const after = lines.slice(finding.line_end);
              nextContent = [...before, ...cleanSug.split(/\r?\n/), ...after].join('\n');
            }
          }
        }

        if (!nextContent && req.aiClient?.isConfigured()) {
          const quoteHint = fmtProfile.singleQuote ? 'single quotes' : 'double quotes';
          const semiHint = fmtProfile.semi ? 'semicolons' : 'no semicolons';
          try {
            const aiRes = await req.aiClient.complete({
              systemPrompt: `Fix the finding using surgical SEARCH/REPLACE blocks (${fmtProfile.tabWidth}-space indent, ${quoteHint}, ${semiHint}).
<<<<<<< SEARCH
exact existing lines
=======
minimal replacement lines
>>>>>>> REPLACE`,
              userPrompt: JSON.stringify({
                finding: {
                  title: finding.title,
                  body: finding.body,
                  line_start: finding.line_start,
                  line_end: finding.line_end,
                  recommendation: finding.recommendation
                },
                file_content: beforeThisPatch
              }),
              temperature: 0.05
            });
            const blocks = parseSearchReplaceBlocks(aiRes.text);
            if (blocks.length > 0) {
              const applied = applySearchReplaceBlocks(beforeThisPatch, blocks);
              if (applied.appliedCount > 0 && applied.updatedContent !== beforeThisPatch) {
                nextContent = applied.updatedContent;
              }
            }
          } catch (err) {
            skippedFindings.push({ findingId: finding.id, file: fileRel, reason: (err as Error).message });
            continue;
          }
        }

        if (!nextContent) {
          skippedFindings.push({
            findingId: finding.id,
            file: fileRel,
            reason: 'No deterministic patch_suggestion or configured AI fixer available'
          });
          continue;
        }

        const reviewVerdict = verifyProposedPatchDiff(beforeThisPatch, nextContent, fileRel);
        if (!reviewVerdict.ok) {
          skippedFindings.push({
            findingId: finding.id,
            file: fileRel,
            reason: `Rejected by fix-review safety gate: ${reviewVerdict.reasons.join('; ')}`
          });
          continue;
        }

        await writeFileAtomic(wtFileAbs, nextContent, worktreePath);
        const checkRes = await runWorktreeValidation(worktreePath, req.validationCommand);
        if (!checkRes.passed) {
          await writeFileAtomic(wtFileAbs, beforeThisPatch, worktreePath);
          skippedFindings.push({
            findingId: finding.id,
            file: fileRel,
            reason: `Rolled back — validation failed: ${checkRes.output.slice(0, 220)}`
          });
          continue;
        }

        currentContent = nextContent;
        lastChecksPassed = checkRes.passed;
        lastChecksOutput = checkRes.output;
        fixedFindingIds.push(finding.id);
        touchedFiles.add(fileRel);
        db.updateFindingStatus(finding.id, 'uncertain');
      }
    }

    const modifiedFiles: Array<{ file: string; content: string }> = [];
    for (const rel of touchedFiles) {
      const abs = safeResolveInside(worktreePath, rel);
      modifiedFiles.push({ file: rel, content: await fs.readFile(abs, 'utf8') });
      await runCommand('git', ['add', '-N', rel], { cwd: worktreePath, timeoutMs: 10_000 }).catch(() => undefined);
    }

    const diffRes = await runCommand('git', ['diff', '--unified=3'], { cwd: worktreePath, timeoutMs: 15_000 });
    const unifiedDiff = maskSecrets(diffRes.stdout);

    const manifest: BatchPrAutoFixManifest = {
      batchId,
      repoId: req.repoId,
      jobId: req.jobId,
      headRef: cleanHead.replace(/^origin\//, '') || 'HEAD',
      baseSha,
      totalFixed: fixedFindingIds.length,
      fixedFindingIds,
      skippedFindings,
      modifiedFiles,
      unifiedDiff,
      checksPassed: lastChecksPassed,
      checksOutput: lastChecksOutput,
      preFixSnapshots,
      createdAt: new Date().toISOString()
    };

    const snapDir = path.join(req.repoPath, '.codepulse', 'snapshots');
    await fs.mkdir(snapDir, { recursive: true });
    await writeFileAtomic(safeResolveInside(snapDir, `${batchId}.json`), JSON.stringify(manifest), snapDir);

    return manifest;
  } finally {
    await removeIsolatedWorktree(req.repoPath, worktreePath, branchName);
  }
}

export type {
  FixReviewVerdict,
  PatchSnapshotRecord,
  SearchReplaceBlock,
  SurgicalSpanEdit
};
export {
  applySearchReplaceBlocks,
  applySurgicalSpanEdits,
  createPreFixSnapshot,
  formatPatchedSource,
  isProtectedBranchName,
  parseSearchReplaceBlocks,
  restorePreFixSnapshot,
  verifyProposedPatchDiff
};
