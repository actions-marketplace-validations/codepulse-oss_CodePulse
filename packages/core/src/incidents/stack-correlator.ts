import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import ErrorStackParser from 'error-stack-parser';
import { SourceMapConsumer, type RawSourceMap } from 'source-map';
import { computeDeterministicEmbedding } from '../ai/local-embeddings.js';
import type { CodePulseDatabase } from '../db/database.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { runCommand } from '../utils/process.js';

export interface CorrelatedCrashFrame {
  rawFile: string;
  resolvedFile: string | null;
  line: number;
  column: number;
  functionName?: string;
  mappedViaSourceMap: boolean;
  lastAuthor?: string;
  lastCommitSha?: string;
  lastCommitSubject?: string;
  codeSnippet?: string;
}

export interface RegressionCommitHit {
  sha: string;
  subject: string;
  date: string;
  files: string[];
  kind: 'revert' | 'hotfix' | 'bugfix';
  similarityScore?: number;
}

export interface IncidentCorrelationReport {
  summary: string;
  frames: CorrelatedCrashFrame[];
  rootCauseCandidate: CorrelatedCrashFrame | null;
  historicalRegressions: RegressionCommitHit[];
}

function normalizeStackText(input: string): string {
  const trimmed = input.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        exception?: { values?: Array<{ type?: string; value?: string; stacktrace?: { frames?: Array<{ filename?: string; lineno?: number; colno?: number; function?: string }> } }> };
        stack?: string;
        stacktrace?: string;
      };
      if (typeof parsed.stack === 'string') return parsed.stack;
      if (typeof parsed.stacktrace === 'string') return parsed.stacktrace;
      const frames = parsed.exception?.values?.[0]?.stacktrace?.frames;
      if (Array.isArray(frames) && frames.length > 0) {
        const lines = frames
          .slice()
          .reverse()
          .map((fr) => `    at ${fr.function || '<anonymous>'} (${fr.filename || 'unknown'}:${fr.lineno ?? 1}:${fr.colno ?? 1})`);
        return `Error: ${parsed.exception?.values?.[0]?.type || 'Exception'}: ${parsed.exception?.values?.[0]?.value || ''}\n${lines.join('\n')}`;
      }
    } catch {
      // treat as plain stack text
    }
  }
  return trimmed;
}

async function resolveFrameViaSourceMap(
  safeRoot: string,
  relCandidate: string,
  line: number,
  column: number
): Promise<{ file: string; line: number; column: number; functionName?: string; mapped: boolean }> {
  const mapCandidates = [`${relCandidate}.map`, relCandidate.replace(/\.js$/i, '.js.map')];
  for (const mapRel of mapCandidates) {
    try {
      const absMap = safeResolveInside(safeRoot, mapRel);
      const rawMap = JSON.parse(await fs.readFile(absMap, 'utf8')) as RawSourceMap;
      const consumer = new SourceMapConsumer(rawMap);
      try {
        const pos = consumer.originalPositionFor({
          line: Math.max(1, line),
          column: Math.max(0, column - 1)
        });
        if (pos?.source && pos.line) {
          const mapDir = path.posix.dirname(mapRel);
          const resolvedSource = toPosixPath(path.posix.normalize(path.posix.join(mapDir, pos.source)))
            .replace(/^(\.\.\/)+/, '');
          return {
            file: resolvedSource,
            line: pos.line,
            column: (pos.column ?? 0) + 1,
            ...(pos.name ? { functionName: pos.name } : {}),
            mapped: true
          };
        }
      } finally {
        const maybeDestroy = (consumer as unknown as { destroy?: () => void }).destroy;
        if (typeof maybeDestroy === 'function') maybeDestroy.call(consumer);
      }
    } catch {
      // Try next candidate
    }
  }
  return { file: relCandidate, line, column, mapped: false };
}

/**
 * Parse V8/Node/Browser/Sentry/OTel stack traces (`error-stack-parser`), resolve `.js.map`
 * source maps (`source-map`) to exact TypeScript lines, correlate against git blame/history,
 * and surface matching historical `revert:`/`hotfix:` regressions (`B6`).
 */
export async function correlateIncidentStackTrace(options: {
  repoPath: string;
  traceOrPayload: string;
  db?: CodePulseDatabase;
  repoId?: string;
}): Promise<IncidentCorrelationReport> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const stackText = normalizeStackText(options.traceOrPayload);
  const syntheticErr = new Error('IncidentTrace');
  syntheticErr.stack = stackText.includes('\n    at ') || /\bat\s+/.test(stackText)
    ? stackText
    : `Error: Trace\n${stackText}`;

  let parsedFrames: Array<{ fileName?: string; lineNumber?: number; columnNumber?: number; functionName?: string }> = [];
  try {
    parsedFrames = ErrorStackParser.parse(syntheticErr);
  } catch {
    parsedFrames = [];
  }

  const frames: CorrelatedCrashFrame[] = [];
  const rootPosix = toPosixPath(safeRoot).toLowerCase();

  for (const fr of parsedFrames.slice(0, 15)) {
    const rawFile = toPosixPath((fr.fileName || '').replace(/^file:\/\/\/?/, ''));
    if (!rawFile || rawFile.startsWith('node:') || /node_modules\//i.test(rawFile)) continue;

    let relGuess = rawFile;
    if (rawFile.toLowerCase().startsWith(rootPosix)) {
      relGuess = rawFile.slice(rootPosix.length).replace(/^\/+/, '');
    } else if (/^[a-z]:\//i.test(rawFile)) {
      const idx = rawFile.toLowerCase().indexOf('/dist/');
      relGuess = idx >= 0 ? rawFile.slice(idx + 1) : path.posix.basename(rawFile);
    }

    const line = Math.max(1, Number(fr.lineNumber ?? 1));
    const column = Math.max(1, Number(fr.columnNumber ?? 1));
    const smRes = await resolveFrameViaSourceMap(safeRoot, relGuess, line, column);

    let resolvedFile: string | null = null;
    for (const candidate of [smRes.file, smRes.file.replace(/^dist\//, 'src/'), relGuess]) {
      try {
        const abs = safeResolveInside(safeRoot, candidate);
        const st = await fs.stat(abs);
        if (st.isFile()) {
          resolvedFile = toPosixPath(candidate);
          break;
        }
      } catch {
        // try next
      }
    }

    let snippet: string | undefined;
    let lastAuthor: string | undefined;
    let lastCommitSha: string | undefined;
    let lastCommitSubject: string | undefined;

    if (resolvedFile) {
      try {
        const content = await fs.readFile(safeResolveInside(safeRoot, resolvedFile), 'utf8');
        const lines = content.split(/\r?\n/);
        const lo = Math.max(0, smRes.line - 3);
        const hi = Math.min(lines.length, smRes.line + 2);
        snippet = lines.slice(lo, hi).map((l, idx) => `${lo + idx + 1}: ${l}`).join('\n');
      } catch {
        // ignore snippet read error
      }

      const gitLast = await runCommand(
        'git',
        ['log', '-n', '1', '--format=%h%x09%an%x09%s', '--', resolvedFile],
        { cwd: safeRoot, timeoutMs: 3000 }
      ).catch(() => ({ exitCode: 1, stdout: '', stderr: '' }));
      if (gitLast.exitCode === 0 && gitLast.stdout.trim()) {
        const [sha, author, subj] = gitLast.stdout.trim().split('\t');
        lastCommitSha = sha;
        lastAuthor = author;
        lastCommitSubject = subj;
      }
    }

    frames.push({
      rawFile: fr.fileName || rawFile,
      resolvedFile,
      line: smRes.line,
      column: smRes.column,
      functionName: smRes.functionName ?? fr.functionName,
      mappedViaSourceMap: smRes.mapped,
      lastAuthor,
      lastCommitSha,
      lastCommitSubject,
      codeSnippet: snippet
    });
  }

  const rootCauseCandidate = frames.find((f) => Boolean(f.resolvedFile)) ?? frames[0] ?? null;
  const touchedFiles = Array.from(new Set(frames.map((f) => f.resolvedFile).filter((x): x is string => Boolean(x))));
  const historicalRegressions = await findHistoricalRegressions({
    repoPath: safeRoot,
    files: touchedFiles,
    queryText: `${stackText.slice(0, 200)} ${touchedFiles.join(' ')}`,
    db: options.db,
    repoId: options.repoId
  });

  const summary = rootCauseCandidate
    ? `Correlated ${frames.length} crash frame(s); root candidate ${rootCauseCandidate.resolvedFile ?? rootCauseCandidate.rawFile}:${rootCauseCandidate.line}${rootCauseCandidate.mappedViaSourceMap ? ' (source-map resolved)' : ''}${rootCauseCandidate.lastCommitSha ? ` · last touch ${rootCauseCandidate.lastCommitSha} by ${rootCauseCandidate.lastAuthor}` : ''}.`
    : 'No workspace stack frames matched in trace payload.';

  return {
    summary,
    frames,
    rootCauseCandidate,
    historicalRegressions
  };
}

/**
 * Regression History Intelligence (`B6`):
 * Parses up to `1,000` past `revert:`, `hotfix:`, and `fix:` commits via `git log`,
 * indexes commit signatures into `sqlite-vec` (via `db.upsertBrainMemoryEmbedding`),
 * and flags recurring historical regression hotspots on touched files.
 */
export async function indexRegressionHistory(options: {
  repoPath: string;
  db?: CodePulseDatabase;
  repoId?: string;
  maxCommits?: number;
}): Promise<{ indexedCommits: number; commits: RegressionCommitHit[] }> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const limit = Math.max(10, Math.min(1000, options.maxCommits ?? 1000));
  const res = await runCommand(
    'git',
    [
      'log',
      '-n',
      String(limit),
      '--grep=revert\\|hotfix\\|rollback\\|regression\\|fix',
      '-i',
      '--name-only',
      '--format=__COMMIT__%H%x09%aI%x09%s'
    ],
    { cwd: safeRoot, timeoutMs: 8000 }
  ).catch(() => ({ exitCode: 1, stdout: '', stderr: '' }));

  if (res.exitCode !== 0 || !res.stdout.trim()) {
    return { indexedCommits: 0, commits: [] };
  }

  const commits: RegressionCommitHit[] = [];
  let cur: RegressionCommitHit | null = null;

  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('__COMMIT__')) {
      if (cur) commits.push(cur);
      const [shaRaw, date = '', ...subjParts] = line.slice('__COMMIT__'.length).split('\t');
      const subject = subjParts.join('\t');
      const kind: RegressionCommitHit['kind'] = /\brevert\b/i.test(subject)
        ? 'revert'
        : /\bhotfix|rollback\b/i.test(subject)
          ? 'hotfix'
          : 'bugfix';
      cur = { sha: (shaRaw || '').slice(0, 12), date, subject, files: [], kind };
    } else if (cur) {
      cur.files.push(toPosixPath(line));
    }
  }
  if (cur) commits.push(cur);

  if (options.db && options.repoId) {
    for (const c of commits.slice(0, 150)) {
      if (c.kind === 'revert' || c.kind === 'hotfix') {
        const entryId = `reg-${crypto.createHash('sha1').update(`${options.repoId}:${c.sha}`).digest('hex').slice(0, 12)}`;
        const vec = computeDeterministicEmbedding(`${c.kind} ${c.subject} ${c.files.join(' ')}`);
        try {
          options.db.upsertBrainMemoryEmbedding({
            entryId,
            repoId: options.repoId,
            embedding: vec
          });
        } catch {
          // non-fatal embedding indexing
        }
      }
    }
  }

  return { indexedCommits: commits.length, commits };
}

export async function findHistoricalRegressions(options: {
  repoPath: string;
  files: string[];
  queryText?: string;
  db?: CodePulseDatabase;
  repoId?: string;
}): Promise<RegressionCommitHit[]> {
  const { commits } = await indexRegressionHistory({
    repoPath: options.repoPath,
    db: options.db,
    repoId: options.repoId
  });
  if (commits.length === 0) return [];
  const fileSet = new Set(options.files.map((f) => toPosixPath(f)));

  let vecHits = new Set<string>();
  if (options.db && options.repoId && options.queryText) {
    try {
      const qVec = computeDeterministicEmbedding(options.queryText);
      const matches = options.db.searchSimilarBrainEntries(options.repoId, qVec, 5);
      vecHits = new Set(matches.filter((m) => m.similarity >= 0.35).map((m) => m.entryId));
    } catch {
      vecHits = new Set();
    }
  }

  return commits
    .filter((c) => {
      if (c.files.some((f) => fileSet.has(f))) return true;
      if (options.repoId && vecHits.size > 0) {
        const entryId = `reg-${crypto.createHash('sha1').update(`${options.repoId}:${c.sha}`).digest('hex').slice(0, 12)}`;
        return vecHits.has(entryId);
      }
      return false;
    })
    .slice(0, 10);
}
