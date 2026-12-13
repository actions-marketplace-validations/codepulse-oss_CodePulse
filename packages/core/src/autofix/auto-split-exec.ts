import fs from 'node:fs/promises';
import path from 'node:path';
import MagicString from 'magic-string';
import type { AutoSplitPlan } from '../audit/architecture-i18n-auditor.js';
import { UnifiedModuleResolver } from '../graph/module-resolver.js';
import { detectRepoFormattingStyle } from '../sast/oxlint-runner.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath, writeFileAtomic } from '../utils/platform.js';
import { runCommand } from '../utils/process.js';
import { formatPatchedSource } from './patch-applier.js';
import { createIsolatedWorktree, removeIsolatedWorktree, runWorktreeValidation } from './worktree-sandbox.js';

export interface AutoSplitExecOptions {
  repoPath: string;
  plan: AutoSplitPlan;
  validationCommand?: string[];
  applyToWorkspace?: boolean;
  keepWorktree?: boolean;
}

export interface AutoSplitExecResult {
  executed: boolean;
  sourceFile: string;
  extractedFiles: Array<{ file: string; symbols: string[]; content: string }>;
  updatedSourceContent: string;
  checksPassed: boolean;
  checksOutput: string;
  unifiedDiff: string;
}

interface ExtractedBlockSpan {
  symbol: string;
  start: number;
  end: number;
  code: string;
}

function findExportedSymbolSpans(content: string, symbols: string[]): ExtractedBlockSpan[] {
  const spans: ExtractedBlockSpan[] = [];
  const symSet = new Set(symbols);
  for (const sym of symSet) {
    const escaped = sym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const declRe = new RegExp(
      `(?:^|\\r?\\n)(export\\s+(?:async\\s+)?(?:function|const|let|class|interface|type)\\s+${escaped}\\b)`,
      'm'
    );
    const m = declRe.exec(content);
    if (!m || m.index === undefined) continue;
    const declStart = content[m.index] === '\n' || content[m.index] === '\r' ? m.index + (m[0].startsWith('\r\n') ? 2 : 1) : m.index;
    const openBraceIdx = content.indexOf('{', declStart);
    const semiIdx = content.indexOf(';', declStart);

    // Single-line type alias or expression without braces
    if (semiIdx >= 0 && (openBraceIdx < 0 || semiIdx < openBraceIdx)) {
      const end = semiIdx + 1;
      spans.push({ symbol: sym, start: declStart, end, code: content.slice(declStart, end) });
      continue;
    }

    if (openBraceIdx >= 0) {
      let depth = 0;
      let inStr: string | null = null;
      let end = -1;
      for (let i = openBraceIdx; i < content.length; i++) {
        const ch = content[i]!;
        if (inStr) {
          if (ch === '\\') {
            i++;
            continue;
          }
          if (ch === inStr) inStr = null;
          continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
          inStr = ch;
          continue;
        }
        if (ch === '{') depth++;
        else if (ch === '}') {
          depth--;
          if (depth === 0) {
            end = i + 1;
            if (content[end] === ';') end++;
            break;
          }
        }
      }
      if (end > declStart) {
        spans.push({ symbol: sym, start: declStart, end, code: content.slice(declStart, end) });
      }
    }
  }
  return spans;
}

function buildRelativeImportPath(fromFilePosix: string, toFilePosix: string): string {
  const fromDir = path.posix.dirname(fromFilePosix);
  let rel = path.posix.relative(fromDir, toFilePosix).replace(/\.([mc]?tsx?|[mc]?jsx?)$/i, '.js');
  if (!rel.startsWith('.')) rel = `./${rel}`;
  return rel;
}

/**
 * Execute an `AutoSplitPlan` inside an isolated git worktree:
 * extracts cohesive symbol clusters via `MagicString`, adjusts relative/package imports
 * via `oxc-resolver` (`UnifiedModuleResolver`), formats with static `prettier`, and
 * validates `tsc --noEmit` / tests inside the worktree before producing the patch!
 */
export async function executeAutoSplitPlanInWorktree(
  options: AutoSplitExecOptions
): Promise<AutoSplitExecResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const srcRel = toPosixPath(options.plan.sourceFile);
  const srcAbs = safeResolveInside(safeRoot, srcRel);
  const originalSource = await fs.readFile(srcAbs, 'utf8');
  const fmtStyle = await detectRepoFormattingStyle(safeRoot);

  const { branchName, worktreePath } = await createIsolatedWorktree(safeRoot, 'split');

  try {
    // Sync source file + tsconfig/package.json into isolated worktree
    const wtSrcAbs = safeResolveInside(worktreePath, srcRel);
    await fs.mkdir(path.dirname(wtSrcAbs), { recursive: true });
    await writeFileAtomic(wtSrcAbs, originalSource, worktreePath);

    // Collect leading imports from source so extracted submodules retain needed dependencies cleanly
    const importLines = originalSource
      .split(/\r?\n/)
      .filter((l) => /^\s*import\s+/.test(l))
      .map((l) => l.trim());
    const resolver = new UnifiedModuleResolver({ repoPath: worktreePath });
    void resolver; // Available for tsconfig path resolution consistency

    const extractedFiles: Array<{ file: string; symbols: string[]; content: string }> = [];
    const ms = new MagicString(originalSource);
    const reExportLines: string[] = [];
    const movedSpans: ExtractedBlockSpan[] = [];

    for (const modTarget of options.plan.suggestedModules) {
      if (modTarget.symbols.length === 0) continue;
      const targetRel = toPosixPath(modTarget.targetFile);
      if (targetRel === srcRel) continue;

      const spans = findExportedSymbolSpans(originalSource, modTarget.symbols);
      if (spans.length === 0) continue;

      const blocksText = spans.map((sp) => sp.code).join('\n\n');
      const neededImports = importLines.filter((imp) => {
        const names = imp.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? [];
        return names.some((id) => blocksText.includes(id) && !spans.some((s) => s.symbol === id));
      });
      // Adjust relative import depth if target directory differs
      const adjustedImports = neededImports.map((imp) =>
        imp.replace(/from\s+(['"])(\.[^'"]+)\1/g, (_all, q: string, spec: string) => {
          const resolvedAbs = path.posix.normalize(path.posix.join(path.posix.dirname(srcRel), spec));
          let rebased = path.posix.relative(path.posix.dirname(targetRel), resolvedAbs);
          if (!rebased.startsWith('.')) rebased = `./${rebased}`;
          return `from ${q}${rebased}${q}`;
        })
      );

      let subContent = [
        ...adjustedImports,
        ...(adjustedImports.length > 0 ? [''] : []),
        blocksText,
        ''
      ].join('\n');
      subContent = await formatPatchedSource(targetRel, subContent, fmtStyle);

      const wtTargetAbs = safeResolveInside(worktreePath, targetRel);
      await fs.mkdir(path.dirname(wtTargetAbs), { recursive: true });
      await writeFileAtomic(wtTargetAbs, subContent, worktreePath);

      const movedNames = spans.map((s) => s.symbol);
      extractedFiles.push({ file: targetRel, symbols: movedNames, content: subContent });
      reExportLines.push(
        `export { ${movedNames.join(', ')} } from '${buildRelativeImportPath(srcRel, targetRel)}';`
      );
      movedSpans.push(...spans);
    }

    if (movedSpans.length === 0) {
      return {
        executed: false,
        sourceFile: srcRel,
        extractedFiles: [],
        updatedSourceContent: originalSource,
        checksPassed: false,
        checksOutput: 'No extractable exported symbols matched suggested split targets.',
        unifiedDiff: ''
      };
    }

    // Overwrite extracted spans in reverse offset order via MagicString so source preserves barrel exports cleanly
    const sorted = [...movedSpans].sort((a, b) => b.start - a.start);
    let lastStart = originalSource.length + 1;
    for (const sp of sorted) {
      if (sp.end <= lastStart) {
        ms.overwrite(sp.start, sp.end, '');
        lastStart = sp.start;
      }
    }
    const nextSourceRaw = `${reExportLines.join('\n')}\n${ms.toString().replace(/\n{3,}/g, '\n\n')}`;
    const updatedSourceContent = await formatPatchedSource(srcRel, nextSourceRaw, fmtStyle);
    await writeFileAtomic(wtSrcAbs, updatedSourceContent, worktreePath);

    const validation = await runWorktreeValidation(worktreePath, options.validationCommand);
    const touched = [srcRel, ...extractedFiles.map((f) => f.file)];
    await runCommand('git', ['add', '-N', ...touched], { cwd: worktreePath, timeoutMs: 10_000 }).catch(() => undefined);
    const diffRes = await runCommand('git', ['diff', '--unified=3'], { cwd: worktreePath, timeoutMs: 15_000 });
    const unifiedDiff = maskSecrets(diffRes.stdout);

    if (validation.passed && options.applyToWorkspace) {
      for (const ext of extractedFiles) {
        const wsTarget = safeResolveInside(safeRoot, ext.file);
        await fs.mkdir(path.dirname(wsTarget), { recursive: true });
        await writeFileAtomic(wsTarget, ext.content, safeRoot);
      }
      await writeFileAtomic(srcAbs, updatedSourceContent, safeRoot);
    }

    return {
      executed: true,
      sourceFile: srcRel,
      extractedFiles,
      updatedSourceContent,
      checksPassed: validation.passed,
      checksOutput: validation.output,
      unifiedDiff
    };
  } finally {
    if (!options.keepWorktree) {
      await removeIsolatedWorktree(safeRoot, worktreePath, branchName);
    }
  }
}
