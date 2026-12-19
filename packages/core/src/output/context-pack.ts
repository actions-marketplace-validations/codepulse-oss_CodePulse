import fs from 'node:fs/promises';
import path from 'node:path';
import ignore from 'ignore';
import { glob } from 'tinyglobby';
import { PrivacyFirewall } from '../ai/privacy-firewall.js';
import { TokenBudgeter } from '../ai/provider.js';
import type { CodePulseDatabase } from '../db/database.js';
import { GitAdapter } from '../git/git-adapter.js';
import { computeWeightedPageRank } from '../graph/pagerank-map.js';
import { TreeSitterGraphIndexer } from '../graph/tree-sitter-indexer.js';
import type { AstNodeRecord, ReviewTarget } from '../types/review.js';
import {
  IGNORED_WALK_DIRS,
  isIgnoredAssetFile,
  maskSecrets,
  resolveSafeDirectory,
  safeResolveInside,
  toPosixPath
} from '../utils/platform.js';
import { isLinguistExcludedPath } from '../indexing/linguist-filter.js';
import { classifySliceDomain, isTestSliceFile } from '../audit/semantic-slices.js';
import { isEligibleAiSourceFile } from '../review/pipeline-stages.js';

export const DEFAULT_PROJECT_IGNORE_DIRS = new Set([
  ...IGNORED_WALK_DIRS,
  '.nuxt',
  '.output',
  '.vercel',
  '_astro',
  '_next'
]);

const SKIP_BINARY_OR_LOCK_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg', '.woff', '.woff2',
  '.ttf', '.eot', '.mp4', '.mp3', '.wav', '.ogg', '.webm', '.zip', '.tar',
  '.gz', '.7z', '.pdf', '.wasm', '.lock', '.exe', '.dll', '.so', '.dylib',
  '.bin', '.map'
]);

const SKIP_LOCK_BASENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'cargo.lock',
  '.codepulseignore',
  '.gitignore',
  '.gitattributes',
  '.ds_store',
  'thumbs.db'
]);

export interface DiscoverFilesOptions {
  /** When true, include compiled/build/vendor directories (`_astro/`, `dist/`, `build/`, etc.) and hashed chunks. */
  includeBuildArtifacts?: boolean;
}

export interface DiscoverFilesStatsResult {
  files: string[];
  skippedBuildArtifactsCount: number;
}

function isExcludedRelPath(rel: string, options?: DiscoverFilesOptions): boolean {
  const clean = toPosixPath(rel).replace(/^\/+/, '');
  if (!clean) return true;
  const parts = clean.split('/');
  const base = parts[parts.length - 1]!.toLowerCase();
  if (SKIP_LOCK_BASENAMES.has(base)) return true;
  const ext = path.posix.extname(base);
  if (SKIP_BINARY_OR_LOCK_EXTS.has(ext)) return true;
  if (options?.includeBuildArtifacts) {
    // Even when opted in, never walk .git or node_modules
    for (let i = 0; i < parts.length - 1; i++) {
      if (parts[i] === '.git' || parts[i] === 'node_modules' || parts[i] === '.codepulse') return true;
    }
    return false;
  }
  for (let i = 0; i < parts.length - 1; i++) {
    if (DEFAULT_PROJECT_IGNORE_DIRS.has(parts[i]!)) return true;
  }
  if (isIgnoredAssetFile(clean)) return true;
  if (isLinguistExcludedPath(clean)) return true;
  return false;
}

async function buildRepoIgnoreMatcher(safeRoot: string): Promise<ReturnType<typeof ignore>> {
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

/**
 * Discover eligible project files AND count how many build/vendor/minified artifacts were skipped.
 */
export async function discoverEligibleProjectFilesWithStats(
  repoPath: string,
  git?: GitAdapter,
  options?: DiscoverFilesOptions
): Promise<DiscoverFilesStatsResult> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const gitAdapter = git ?? new GitAdapter(safeRoot);
  const ig = await buildRepoIgnoreMatcher(safeRoot);
  const isGit = await gitAdapter.isGitRepo();
  let skippedBuildArtifactsCount = 0;

  if (isGit) {
    const [tracked, untracked] = await Promise.all([
      gitAdapter.listTrackedFiles().catch(() => [] as string[]),
      gitAdapter.listUntrackedFiles().catch(() => [] as string[])
    ]);
    const combined = Array.from(new Set([...tracked, ...untracked]));
    const files = combined.filter((rel) => {
      const clean = toPosixPath(rel);
      if (isExcludedRelPath(clean, options)) {
        if (!options?.includeBuildArtifacts && (isIgnoredAssetFile(clean) || isLinguistExcludedPath(clean) || clean.split('/').slice(0, -1).some((p) => DEFAULT_PROJECT_IGNORE_DIRS.has(p)))) {
          skippedBuildArtifactsCount++;
        }
        return false;
      }
      try {
        if (ig.ignores(clean)) {
          skippedBuildArtifactsCount++;
          return false;
        }
        return true;
      } catch {
        return true;
      }
    });
    return { files, skippedBuildArtifactsCount };
  }

  const ignoreGlobs = options?.includeBuildArtifacts
    ? ['**/.git/**', '**/node_modules/**', '**/.codepulse/**']
    : Array.from(DEFAULT_PROJECT_IGNORE_DIRS).map((d) => `**/${d}/**`);
  const candidates = await glob(['**/*'], {
    cwd: safeRoot,
    onlyFiles: true,
    dot: true,
    followSymbolicLinks: false,
    ignore: ignoreGlobs
  }).catch(() => [] as string[]);

  if (!options?.includeBuildArtifacts) {
    const allBuildCount = await glob(
      ['_astro/**', 'dist/**', 'build/**', '.next/**', '.nuxt/**', '.svelte-kit/**', 'out/**', 'coverage/**', 'vendor/**'],
      {
        cwd: safeRoot,
        onlyFiles: true,
        dot: true,
        followSymbolicLinks: false,
        ignore: ['**/node_modules/**', '**/.git/**']
      }
    ).catch(() => [] as string[]);
    skippedBuildArtifactsCount += allBuildCount.length;
  }

  const out: string[] = [];
  for (const rawRel of candidates) {
    const rel = toPosixPath(rawRel);
    try {
      if (ig.ignores(rel)) continue;
    } catch {
      // Ignore malformed ignore pattern on unusual filenames
    }
    if (!isExcludedRelPath(rel, options)) out.push(rel);
    else if (!options?.includeBuildArtifacts) skippedBuildArtifactsCount++;
  }
  return { files: out.sort(), skippedBuildArtifactsCount };
}

/**
 * Deterministically discover ALL eligible project files across Git or plain folders,
 * honoring `.gitignore`, `.codepulseignore`, and standard dependency/build ignore dirs
 * with zero arbitrary 200-file truncation.
 */
export async function discoverEligibleProjectFiles(
  repoPath: string,
  git?: GitAdapter,
  options?: DiscoverFilesOptions
): Promise<string[]> {
  const res = await discoverEligibleProjectFilesWithStats(repoPath, git, options);
  return res.files;
}

async function computeParallelFileStatsBytes(safeRoot: string, files: string[]): Promise<number> {
  const BATCH_SIZE = 64;
  let totalBytes = 0;
  for (let i = 0; i < files.length; i += BATCH_SIZE) {
    const slice = files.slice(i, i + BATCH_SIZE);
    const sizes = await Promise.all(
      slice.map(async (f) => {
        try {
          const targetPath = safeResolveInside(safeRoot, f);
          const st = await fs.stat(targetPath);
          return st.isFile() ? st.size : 0;
        } catch {
          return 0;
        }
      })
    );
    for (const s of sizes) totalBytes += s;
  }
  return totalBytes;
}

export interface PreFlightEstimate {
  fileCount: number;
  eligibleCodeFiles: number;
  testFilesCount: number;
  nonCodeFilesCount: number;
  semanticSliceCount: number;
  rawBytes: number;
  rawCodeBytes: number;
  rawTokens: number;
  astSlicedTokens: number;
  tokenSavingsPercent: number;
  estimatedCostUsd: number;
  model: string;
}

/**
 * Estimate raw tokens vs AST-sliced tokens & BYOK cost before launching a scan.
 */
export async function estimateScanPreFlight(options: {
  db: CodePulseDatabase;
  repoId: string;
  repoPath: string;
  target: ReviewTarget;
  baseRef?: string;
  headRef?: string;
  model?: string;
}): Promise<PreFlightEstimate> {
  const { repoPath, target, baseRef, headRef, model = 'gemini-2.5-pro' } = options;
  const safeRoot = resolveSafeDirectory(repoPath);
  const git = new GitAdapter(safeRoot);
  const isGit = await git.isGitRepo();

  let files: string[] = [];
  let slicedChars = 0;

  if (target === 'local_uncommitted' && isGit) {
    const diff = await git.getLocalUncommittedDiff();
    files = diff.map((d) => toPosixPath(d.newPath));
    slicedChars = diff.reduce((acc, d) => acc + d.rawDiff.length, 0);
  } else if ((target === 'branch_diff' || target === 'pr') && isGit) {
    const diff = await git.getBranchDiff(baseRef, headRef ?? 'HEAD');
    files = diff.map((d) => toPosixPath(d.newPath));
    slicedChars = diff.reduce((acc, d) => acc + d.rawDiff.length, 0);
  } else {
    files = await discoverEligibleProjectFiles(safeRoot, git);
  }

  let testFilesCount = 0;
  let nonCodeFilesCount = 0;
  const eligibleCodeFilesList: string[] = [];
  const domainCounts = new Map<string, number>();

  for (const f of files) {
    if (isTestSliceFile(f)) {
      testFilesCount++;
      domainCounts.set('tests', (domainCounts.get('tests') ?? 0) + 1);
    } else if (!isEligibleAiSourceFile(f)) {
      nonCodeFilesCount++;
      const dom = classifySliceDomain(f).domain;
      domainCounts.set(dom, (domainCounts.get(dom) ?? 0) + 1);
    } else {
      eligibleCodeFilesList.push(f);
      const dom = classifySliceDomain(f).domain;
      domainCounts.set(dom, (domainCounts.get(dom) ?? 0) + 1);
    }
  }

  let semanticSliceCount = 0;
  for (const count of domainCounts.values()) {
    semanticSliceCount += Math.max(1, Math.ceil(count / 45));
  }
  if (files.length === 0) semanticSliceCount = 0;

  const [rawBytes, rawCodeBytes] = await Promise.all([
    computeParallelFileStatsBytes(safeRoot, files),
    computeParallelFileStatsBytes(safeRoot, eligibleCodeFilesList)
  ]);
  const effectiveCodeChars = eligibleCodeFilesList.length > 0 ? rawCodeBytes : rawBytes;

  // For full-repo scans, AST slicing compresses ~65% of boilerplate/non-symbol tokens
  if (slicedChars === 0 && effectiveCodeChars > 0) {
    slicedChars = Math.round(effectiveCodeChars * 0.35);
  }

  const rawTokens = files.length === 0 ? 0 : Math.max(1, Math.round(effectiveCodeChars / 4));
  const astSlicedTokens =
    files.length === 0 ? 0 : Math.max(1, Math.min(rawTokens, Math.round((slicedChars || effectiveCodeChars) / 4)));
  const tokenSavingsPercent =
    rawTokens > astSlicedTokens ? Math.round(((rawTokens - astSlicedTokens) / rawTokens) * 100) : 0;

  const budgeter = new TokenBudgeter();
  budgeter.recordUsage(astSlicedTokens);
  const estimatedCostUsd = budgeter.estimateCostUsd(model);

  return {
    fileCount: files.length,
    eligibleCodeFiles: eligibleCodeFilesList.length,
    testFilesCount,
    nonCodeFilesCount,
    semanticSliceCount,
    rawBytes,
    rawCodeBytes,
    rawTokens,
    astSlicedTokens,
    tokenSavingsPercent,
    estimatedCostUsd,
    model
  };
}

export interface CompressedContextResult {
  compressedText: string;
  originalTokens: number;
  compressedTokens: number;
  compressionRatio: number;
  tokensSavedPercent: number;
  firewallRedactions: number;
}

function stripMultilineCommentsLinear(input: string): string {
  let out = '';
  let i = 0;
  let quote: '"' | "'" | '`' | null = null;
  while (i < input.length) {
    const ch = input[i]!;
    const next = input[i + 1];
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < input.length) {
        out += input[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      out += '//';
      i += 2;
      while (i < input.length && input[i] !== '\n') {
        out += input[i]!;
        i++;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = input.indexOf('*/', i + 2);
      if (end < 0) {
        out += input.slice(i);
        break;
      }
      const block = input.slice(i, end + 2);
      if (/(?:TODO|FIXME|@route|@security)/i.test(block)) {
        out += block;
      } else if (block.includes('\n')) {
        out += '\n';
      }
      i = end + 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/**
 * Compress a source file into an AST Skeleton (`repomix` skeleton mode):
 * preserves imports, exports, class/interface/type signatures, route handlers, and comments
 * while collapsing large non-critical function bodies cleanly before PrivacyFirewall redaction.
 */
export function compressFileToAstSkeleton(
  filePath: string,
  content: string,
  astNodes?: AstNodeRecord[]
): string {
  const posix = toPosixPath(filePath);
  const lines = content.split(/\r?\n/);
  if (lines.length <= 60) return content;

  const nodeSpans = (astNodes ?? [])
    .filter(
      (n) =>
        toPosixPath(n.file) === posix &&
        (n.kind === 'function' || n.kind === 'method') &&
        n.lineEnd - n.lineStart >= 14
    )
    .sort((a, b) => a.lineStart - b.lineStart);

  if (nodeSpans.length === 0) {
    // Structural brace/import/export outline when AST spans are absent
    const kept: string[] = [];
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]!;
      const trimmed = l.trim();
      if (
        i < 25 ||
        /^(?:export\s+|import\s+|class\s+|interface\s+|type\s+|enum\s+|function\s+|async\s+function\s+|def\s+|func\s+|pub\s+(?:fn|struct|enum)|@(?:Get|Post|Put|Delete|Patch)|\/\/|\/\*)/.test(
          trimmed
        )
      ) {
        kept.push(l);
      }
    }
    return kept.length > 0 ? kept.join('\n') : lines.slice(0, 80).join('\n');
  }

  const out: string[] = [];
  let cursor = 1;
  for (const fn of nodeSpans) {
    while (cursor <= Math.min(fn.lineStart, lines.length)) {
      out.push(lines[cursor - 1]!);
      cursor++;
    }
    const collapseEnd = Math.min(fn.lineEnd - 1, lines.length);
    if (collapseEnd >= cursor + 2) {
      const hiddenCount = collapseEnd - cursor + 1;
      out.push(`  /* ... ${hiddenCount} lines collapsed in ${fn.name}() [L${fn.lineStart}-L${fn.lineEnd}] ... */`);
      cursor = collapseEnd + 1;
    }
    if (fn.lineEnd <= lines.length && cursor === fn.lineEnd) {
      out.push(lines[fn.lineEnd - 1]!);
      cursor++;
    }
  }
  while (cursor <= lines.length) {
    out.push(lines[cursor - 1]!);
    cursor++;
  }
  return out.join('\n');
}

/**
 * Repomix-inspired deterministic Context Compressor:
 * strips redundant block comments/excess whitespace while keeping signatures,
 * routes, imports, and code density intact, and scrubs secrets via PrivacyFirewall.
 */
export function compressContextDeterministic(
  filesAndContents: Array<{ file: string; content: string; rankScore?: number }>,
  options?: {
    maxChars?: number;
    stripComments?: boolean;
    enablePrivacyFirewall?: boolean;
    astSkeleton?: boolean;
    astNodes?: AstNodeRecord[];
  }
): CompressedContextResult {
  const maxChars = options?.maxChars ?? 64_000;
  const stripComments = options?.stripComments !== false;
  const enableFirewall = options?.enablePrivacyFirewall !== false;

  const sorted = [...filesAndContents].sort((a, b) => (b.rankScore ?? 50) - (a.rankScore ?? 50));
  const rawJoined = sorted.map((item) => item.content).join('\n');
  const originalTokens = Math.max(1, TokenBudgeter.estimateTokens(rawJoined));

  const firewall = new PrivacyFirewall();
  let firewallRedactions = 0;
  const chunks: string[] = [];
  let usedChars = 0;

  for (const item of sorted) {
    let body = options?.astSkeleton
      ? compressFileToAstSkeleton(item.file, item.content, options.astNodes)
      : item.content;
    if (stripComments) {
      // Strip multiline /* ... */ comments while preserving JSDoc @route / TODO annotations when compact
      body = stripMultilineCommentsLinear(body);
      // Remove blank/whitespace-only bloat (>1 empty line -> 1 line) and trim trailing spaces
      body = body
        .split(/\r?\n/)
        .map((line) => line.trimEnd())
        .filter((line, idx, arr) => line.length > 0 || (idx > 0 && arr[idx - 1]!.length > 0))
        .join('\n');
    }

    if (enableFirewall) {
      const res = firewall.redact(body);
      body = res.redacted;
      firewallRedactions += res.entries.length;
    } else {
      body = maskSecrets(body);
    }

    const header = `## ${item.file}${item.rankScore !== undefined ? ` (centrality=${item.rankScore})` : ''}\n\`\`\`\n`;
    const footer = `\n\`\`\`\n`;
    const budgetLeft = maxChars - usedChars;
    if (budgetLeft <= header.length + footer.length + 80) break;

    const slicedBody = body.length + header.length + footer.length > budgetLeft
      ? `${body.slice(0, budgetLeft - header.length - footer.length - 30)}\n/* ...truncated by centrality budget... */`
      : body;
    const section = `${header}${slicedBody}${footer}`;
    chunks.push(section);
    usedChars += section.length;
  }

  const compressedText = maskSecrets(chunks.join('\n'));
  const compressedTokens = Math.max(1, TokenBudgeter.estimateTokens(compressedText));
  const compressionRatio = Number((originalTokens / compressedTokens).toFixed(2));
  const tokensSavedPercent =
    originalTokens > compressedTokens ? Math.round(((originalTokens - compressedTokens) / originalTokens) * 100) : 0;

  return {
    compressedText,
    originalTokens,
    compressedTokens,
    compressionRatio,
    tokensSavedPercent,
    firewallRedactions
  };
}

/**
 * Generate a `repomix`-style secret-masked & PageRank-prioritized architectural context pack
 * (Markdown or XML) containing the Tree-sitter AST graph summary + compressed source files.
 */
export async function generateSmartContextPack(options: {
  db: CodePulseDatabase;
  repoId: string;
  repoPath: string;
  repoName: string;
  format?: 'markdown' | 'xml';
  maxFiles?: number;
  compress?: boolean;
}): Promise<{ content: string; fileCount: number; estimatedTokens: number; compressionRatio: number }> {
  const { db, repoId, repoPath, repoName, format = 'markdown', maxFiles = 2000, compress = true } = options;
  const indexer = new TreeSitterGraphIndexer(db);
  await indexer.indexRepository(repoId, repoPath);

  const nodes = db.getAstNodesForRepo(repoId);
  const edges = db.getAstEdgesForRepo(repoId);
  const slices = db.listSlices(repoId);
  const ranked = computeWeightedPageRank(nodes, edges);
  const scoreMap = new Map(ranked.map((r) => [r.file, r.normalizedScore]));
  const files = ranked.length > 0
    ? ranked.slice(0, maxFiles).map((r) => r.file)
    : Array.from(new Set(nodes.map((n) => n.file))).slice(0, maxFiles);

  const loadedFiles: Array<{ file: string; content: string; rankScore: number }> = [];
  for (const f of files) {
    let text = '';
    try {
      const abs = safeResolveInside(repoPath, f);
      text = await fs.readFile(abs, 'utf8');
    } catch {
      text = '';
    }
    loadedFiles.push({ file: f, content: text, rankScore: scoreMap.get(f) ?? 50 });
  }

  const escXmlAttr = (v: string) =>
    v.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const wrapCdata = (v: string) => `<![CDATA[${v.replace(/\]\]>/g, ']]]]><![CDATA[>')}]]>`;

  let compressionRatio = 1;
  const chunks: string[] = [];
  if (format === 'xml') {
    const compressed = compress
      ? compressContextDeterministic(loadedFiles, { maxChars: 96_000 })
      : null;
    compressionRatio = compressed?.compressionRatio ?? 1;
    chunks.push(`<codepulse_context repo="${escXmlAttr(repoName)}" compression_ratio="${compressionRatio}">`);
    chunks.push('  <ast_summary>');
    for (const s of slices) {
      chunks.push(`    <slice domain="${escXmlAttr(s.domain)}" risk="${s.riskScore}" files="${s.files.length}" />`);
    }
    chunks.push('  </ast_summary>');
    if (compressed) {
      chunks.push(`  <compressed_pack tokens="${compressed.compressedTokens}" saved_percent="${compressed.tokensSavedPercent}">`);
      chunks.push(`    ${wrapCdata(compressed.compressedText)}`);
      chunks.push('  </compressed_pack>');
    } else {
      chunks.push('  <files>');
      for (const item of loadedFiles) {
        chunks.push(
          `    <file path="${escXmlAttr(item.file)}" centrality="${item.rankScore}">${wrapCdata(maskSecrets(item.content.slice(0, 8000)))}</file>`
        );
      }
      chunks.push('  </files>');
    }
    chunks.push('</codepulse_context>');
  } else if (compress) {
    const compressed = compressContextDeterministic(loadedFiles, { maxChars: 96_000 });
    compressionRatio = compressed.compressionRatio;
    chunks.push(`# Smart Context Pack — ${repoName}`);
    chunks.push(
      `Indexed ${files.length} PageRank-prioritized files (${nodes.length} AST symbols). Compression: ${compressed.compressionRatio}x (${compressed.tokensSavedPercent}% tokens saved).`
    );
    chunks.push('');
    chunks.push(compressed.compressedText);
  } else {
    chunks.push(`# Smart Context Pack — ${repoName}`);
    chunks.push(`Indexed ${files.length} files (${nodes.length} AST symbols).`);
    chunks.push('');
    for (const item of loadedFiles) {
      chunks.push(`## \`${item.file}\``);
      chunks.push('```');
      chunks.push(maskSecrets(item.content.slice(0, 8000)));
      chunks.push('```');
      chunks.push('');
    }
  }

  const content = maskSecrets(chunks.join('\n'));
  return {
    content,
    fileCount: files.length,
    estimatedTokens: TokenBudgeter.estimateTokens(content),
    compressionRatio
  };
}
