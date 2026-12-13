import path from 'node:path';
import MagicString from 'magic-string';

export interface SearchReplaceBlock {
  index: number;
  search: string;
  replace: string;
}

export interface SurgicalSpanEdit {
  start: number;
  end: number;
  replacement: string;
}

export interface FixReviewVerdict {
  ok: boolean;
  reasons: string[];
  lineDelta: number;
}

/**
 * Parse Aider-style `<<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE` blocks cleanly.
 */
export function parseSearchReplaceBlocks(text: string): SearchReplaceBlock[] {
  const blocks: SearchReplaceBlock[] = [];
  const lines = text.split(/\r?\n/);
  let idx = 0;
  let state: 'idle' | 'search' | 'replace' = 'idle';
  let searchBuf: string[] = [];
  let replaceBuf: string[] = [];
  for (const line of lines) {
    if (state === 'idle') {
      if (/^<{7}\s*SEARCH\s*$/.test(line)) {
        state = 'search';
        searchBuf = [];
        replaceBuf = [];
      }
    } else if (state === 'search') {
      if (/^={7}\s*$/.test(line)) {
        state = 'replace';
      } else {
        searchBuf.push(line);
      }
    } else if (/^>{7}\s*REPLACE\s*$/.test(line)) {
      blocks.push({ index: idx++, search: searchBuf.join('\n'), replace: replaceBuf.join('\n') });
      state = 'idle';
    } else {
      replaceBuf.push(line);
    }
  }
  return blocks;
}

/**
 * Apply parsed `SEARCH/REPLACE` blocks with exact match first and whitespace-tolerant
 * line-trim fallback, optionally filtered to specific hunk indices.
 */
export function applySearchReplaceBlocks(
  originalContent: string,
  blocks: SearchReplaceBlock[],
  selectedIndices?: number[]
): { updatedContent: string; appliedCount: number; failedCount: number } {
  let content = originalContent;
  let appliedCount = 0;
  let failedCount = 0;
  const allowSet = selectedIndices ? new Set(selectedIndices) : null;

  for (const block of blocks) {
    if (allowSet && !allowSet.has(block.index)) continue;
    if (!block.search) {
      failedCount++;
      continue;
    }

    if (content.includes(block.search)) {
      content = content.replace(block.search, () => block.replace);
      appliedCount++;
      continue;
    }

    const norm = (s: string) => s.split(/\r?\n/).map((l) => l.trimEnd());
    const contentLines = content.split(/\r?\n/);
    const searchLines = norm(block.search);
    let matchedStart = -1;
    for (let i = 0; i <= contentLines.length - searchLines.length; i++) {
      let ok = true;
      for (let j = 0; j < searchLines.length; j++) {
        if (contentLines[i + j]!.trim() !== searchLines[j]!.trim()) {
          ok = false;
          break;
        }
      }
      if (ok) {
        matchedStart = i;
        break;
      }
    }

    if (matchedStart >= 0) {
      const replacementLines = block.replace.split(/\r?\n/);
      const nextLines = [
        ...contentLines.slice(0, matchedStart),
        ...replacementLines,
        ...contentLines.slice(matchedStart + searchLines.length)
      ];
      content = nextLines.join('\n');
      appliedCount++;
    } else {
      failedCount++;
    }
  }

  return { updatedContent: content, appliedCount, failedCount };
}

/**
 * Apply byte/character-exact AST span edits cleanly using `MagicString` without shifting offsets.
 */
export function applySurgicalSpanEdits(
  originalContent: string,
  edits: SurgicalSpanEdit[]
): { updatedContent: string; appliedCount: number } {
  if (edits.length === 0) return { updatedContent: originalContent, appliedCount: 0 };
  const s = new MagicString(originalContent);
  let appliedCount = 0;
  const sorted = [...edits].sort((a, b) => b.start - a.start);
  let lastStart = originalContent.length + 1;
  for (const ed of sorted) {
    if (ed.start < 0 || ed.end < ed.start || ed.end > originalContent.length || ed.end > lastStart) {
      continue;
    }
    s.overwrite(ed.start, ed.end, ed.replacement);
    lastStart = ed.start;
    appliedCount++;
  }
  return { updatedContent: s.toString(), appliedCount };
}

/**
 * Format patched code in-memory using `prettier/standalone` with static ESBuild-safe plugin imports.
 */
export async function formatPatchedSource(
  filePath: string,
  content: string,
  style?: { tabWidth?: number; singleQuote?: boolean; semi?: boolean }
): Promise<string> {
  const ext = path.extname(filePath).toLowerCase();
  const parserByExt: Record<string, string> = {
    '.ts': 'typescript',
    '.mts': 'typescript',
    '.cts': 'typescript',
    '.tsx': 'typescript',
    '.js': 'babel',
    '.mjs': 'babel',
    '.cjs': 'babel',
    '.jsx': 'babel',
    '.json': 'json',
    '.css': 'css',
    '.scss': 'scss',
    '.less': 'less',
    '.html': 'html',
    '.md': 'markdown',
    '.yaml': 'yaml',
    '.yml': 'yaml'
  };
  const parser = parserByExt[ext];
  if (!parser) return content;

  try {
    const [prettier, tsMod, babelMod, estreeMod, postcssMod, htmlMod, mdMod, yamlMod] = await Promise.all([
      import('prettier/standalone'),
      import('prettier/plugins/typescript'),
      import('prettier/plugins/babel'),
      import('prettier/plugins/estree'),
      import('prettier/plugins/postcss'),
      import('prettier/plugins/html'),
      import('prettier/plugins/markdown'),
      import('prettier/plugins/yaml')
    ]);
    const unwrap = (m: unknown) => ((m as { default?: unknown }).default ?? m) as never;
    return await prettier.format(content, {
      parser,
      tabWidth: style?.tabWidth ?? 2,
      singleQuote: style?.singleQuote ?? true,
      semi: style?.semi ?? true,
      plugins: [
        unwrap(tsMod),
        unwrap(babelMod),
        unwrap(estreeMod),
        unwrap(postcssMod),
        unwrap(htmlMod),
        unwrap(mdMod),
        unwrap(yamlMod)
      ]
    });
  } catch {
    return content;
  }
}

/**
 * Deterministic `fix-review` safety gate run BEFORE persisting or shipping any Auto-Fix diff.
 */
export function verifyProposedPatchDiff(
  originalContent: string,
  patchedContent: string,
  filePath: string
): FixReviewVerdict {
  const reasons: string[] = [];
  if (originalContent === patchedContent) {
    reasons.push('no-op patch produces zero diff');
  }
  const origLines = originalContent.split(/\r?\n/);
  const nextLines = patchedContent.split(/\r?\n/);
  const lineDelta = nextLines.length - origLines.length;

  if (origLines.length >= 20 && nextLines.length < Math.floor(origLines.length * 0.45)) {
    reasons.push(`patch truncates >55% of ${filePath} (${origLines.length} -> ${nextLines.length} lines)`);
  }
  if (
    /(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/.test(patchedContent) &&
    !/(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/.test(originalContent)
  ) {
    reasons.push('patch introduces literal credential/private key material');
  }

  const ext = path.extname(filePath).toLowerCase();
  if (['.ts', '.tsx', '.js', '.jsx', '.json'].includes(ext)) {
    const diffBrace = (s: string) => (s.match(/\{/g)?.length ?? 0) - (s.match(/\}/g)?.length ?? 0);
    if (diffBrace(patchedContent) !== diffBrace(originalContent) && diffBrace(patchedContent) !== 0) {
      reasons.push(`unbalanced curly braces introduced in ${filePath}`);
    }
  }

  return { ok: reasons.length === 0, reasons, lineDelta };
}
