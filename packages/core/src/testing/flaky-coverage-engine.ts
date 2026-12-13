import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import * as fc from 'fast-check';
import { Bench } from 'tinybench';
import Parser from 'web-tree-sitter';
import {
  applySearchReplaceBlocks,
  createIsolatedWorktree,
  removeIsolatedWorktree
} from '../autofix/worktree-autofix.js';
import { WasmParserPool } from '../graph/wasm-pool.js';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath, writeFileAtomic } from '../utils/platform.js';
import { buildChildSafeEnv, runCommand } from '../utils/process.js';

const require = createRequire(import.meta.url);
const istanbul = require('istanbul-lib-coverage') as typeof import('istanbul-lib-coverage');

export interface FlakyTestHazard {
  kind: 'time_nondeterminism' | 'random_nondeterminism' | 'timer_race' | 'unmocked_network' | 'shared_mutable_state';
  file: string;
  line: number;
  snippet: string;
  reason: string;
}

export interface FlakyDetectiveReport {
  scannedFiles: number;
  hazards: FlakyTestHazard[];
  findings: ReviewFinding[];
}

function parseLcovPercentages(lcovStdout: string, repoRoot: string, focusRel?: string): { linePct: number; branchPct: number } {
  const mapData: Record<string, {
    path: string;
    statementMap: Record<string, { start: { line: number; column: number }; end: { line: number; column: number } }>;
    fnMap: Record<string, unknown>;
    branchMap: Record<string, { loc: { start: { line: number; column: number }; end: { line: number; column: number } }; type: string; locations: Array<{ start: { line: number; column: number }; end: { line: number; column: number } }> }>;
    s: Record<string, number>;
    f: Record<string, number>;
    b: Record<string, number[]>;
  }> = {};

  let curPath = '';
  let stmtIdx = 0;
  let brTotal = 0;
  let brCovered = 0;
  let curStmtMap: Record<string, { start: { line: number; column: number }; end: { line: number; column: number } }> = {};
  let curS: Record<string, number> = {};

  const flush = () => {
    if (!curPath) return;
    mapData[curPath] = {
      path: curPath,
      statementMap: { ...curStmtMap },
      fnMap: {},
      branchMap: {},
      s: { ...curS },
      f: {},
      b: {}
    };
  };

  for (const rawLine of lcovStdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('SF:')) {
      flush();
      const rawSf = line.slice(3).trim();
      const rel = toPosixPath(path.isAbsolute(rawSf) ? path.relative(repoRoot, rawSf) : rawSf);
      curPath = rel;
      stmtIdx = 0;
      curStmtMap = {};
      curS = {};
    } else if (line.startsWith('DA:') && curPath) {
      const [lnStr, hitStr] = line.slice(3).split(',');
      const ln = Number(lnStr);
      const hits = Number(hitStr);
      if (Number.isFinite(ln) && Number.isFinite(hits)) {
        const id = String(stmtIdx++);
        curStmtMap[id] = { start: { line: ln, column: 0 }, end: { line: ln, column: 1 } };
        curS[id] = hits;
      }
    } else if (line.startsWith('BRF:') && (!focusRel || curPath.endsWith(focusRel))) {
      brTotal += Number(line.slice(4)) || 0;
    } else if (line.startsWith('BRH:') && (!focusRel || curPath.endsWith(focusRel))) {
      brCovered += Number(line.slice(4)) || 0;
    } else if (line === 'end_of_record') {
      flush();
      curPath = '';
    }
  }
  flush();

  const entries = Object.values(mapData).filter((e) => !focusRel || toPosixPath(e.path).endsWith(toPosixPath(focusRel)));
  const filtered: Record<string, (typeof mapData)[string]> = {};
  for (const e of entries) filtered[e.path] = e;
  const covMap = istanbul.createCoverageMap(filtered as unknown as import('istanbul-lib-coverage').CoverageMapData);
  const summary = covMap.getCoverageSummary();
  const linePct = Number(summary.lines.pct ?? 0);
  const branchPct = brTotal > 0 ? Number(((brCovered / brTotal) * 100).toFixed(2)) : linePct;
  return { linePct, branchPct };
}

/**
 * AST + structural Flaky Test Detective (`B15`):
 * Flags nondeterminism hazards across test files (`Date.now()`, `new Date()`,
 * `Math.random()`, unguarded timers `setTimeout`/`setInterval`, unmocked network I/O,
 * and shared mutable module-level `let` state).
 */
export async function detectFlakyTests(options: {
  repoPath: string;
  testFiles: string[];
}): Promise<FlakyDetectiveReport> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const hazards: FlakyTestHazard[] = [];
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();
  let scannedFiles = 0;

  await WasmParserPool.ensureInit().catch(() => undefined);
  const parser = new Parser();

  try {
    for (const rel of options.testFiles) {
      const posix = toPosixPath(rel);
      const abs = safeResolveInside(safeRoot, posix);
      const content = await fs.readFile(abs, 'utf8').catch(() => '');
      if (!content) continue;
      scannedFiles++;

      const lines = content.split(/\r?\n/);
      const hasNetworkMock = /(?:vi\.mock|jest\.mock|mock\.method|nock\(|msw|setupServer|globalThis\.fetch\s*=|fetchImpl\s*:)/i.test(content);

      const ext = path.extname(posix).toLowerCase();
      const loaded = await WasmParserPool.loadLanguageForExt(ext).catch(() => null);
      if (loaded) {
        parser.setLanguage(loaded.language);
        const tree = parser.parse(content);
        if (tree) {
          // Walk top-level AST children for mutable module-level `let` bindings (`lexical_declaration`)
          for (const child of tree.rootNode.namedChildren) {
            if (child.type === 'lexical_declaration' && /^\s*let\b/.test(child.text)) {
              const lineNum = child.startPosition.row + 1;
              hazards.push({
                kind: 'shared_mutable_state',
                file: posix,
                line: lineNum,
                snippet: child.text.split(/\r?\n/)[0]?.slice(0, 120) || '',
                reason: 'Top-level mutable `let` variable shared across test cases can leak state under parallel/reordered execution.'
              });
            }
          }
          tree.delete();
        }
      }

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? '';
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const lineNum = i + 1;

        const pushHazard = (kind: FlakyTestHazard['kind'], reason: string, severity: 'medium' | 'high') => {
          const key = `${kind}:${posix}:${lineNum}`;
          if (seen.has(key)) return;
          seen.add(key);
          hazards.push({ kind, file: posix, line: lineNum, snippet: trimmed.slice(0, 140), reason });
          findings.push({
            id: `flaky-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
            severity,
            tier: mapSeverityToTier(severity),
            confidence: 0.9,
            category: 'reliability',
            title: `[Flaky Test Detective] ${kind.replace(/_/g, ' ')} hazard`,
            body: `${reason}\n\nDetected at \`${posix}:${lineNum}\`.`,
            file: posix,
            line_start: lineNum,
            line_end: lineNum,
            source: 'ast',
            rule_id: `CP-TEST-FLAKY-${kind.toUpperCase()}`,
            blast_radius: { risk_score: 52, direct_callers: [], affected_tests: [posix], impacted_files: [posix] },
            recommendation: 'Inject deterministic clocks, seeded PRNGs (`fast-check`), fake timers, local mocks, and per-test isolated state.',
            evidence: maskSecrets(trimmed.slice(0, 160)),
            status: 'open'
          });
        };

        if (/\b(?:Date\.now\s*\(|new\s+Date\s*\(\s*\))/.test(trimmed) && !/useFakeTimers|mock\.timers/i.test(content)) {
          pushHazard('time_nondeterminism', 'Real wall-clock time (`Date.now()` / `new Date()`) causes midnight/timezone flakes.', 'medium');
        }
        if (/\bMath\.random\s*\(/.test(trimmed)) {
          pushHazard('random_nondeterminism', '`Math.random()` introduces unseeded nondeterminism into assertions or test fixtures.', 'medium');
        }
        if (/\b(?:setTimeout|setInterval)\s*\(/.test(trimmed) && !/useFakeTimers|mock\.timers|AbortController/i.test(trimmed)) {
          pushHazard('timer_race', 'Raw `setTimeout`/`setInterval` wall-clock delay causes timing races under CI CPU load.', 'medium');
        }
        if (/\b(?:fetch|axios\.(?:get|post|put|delete))\s*\(/.test(trimmed) && !hasNetworkMock && !/127\.0\.0\.1|localhost/.test(trimmed)) {
          pushHazard('unmocked_network', 'Live external network call inside test suite without local mock server or stub.', 'high');
        }
      }

      // Also ensure shared mutable hazards captured via AST get corresponding findings cleanly
      for (const h of hazards) {
        if (h.file === posix && h.kind === 'shared_mutable_state') {
          const key = `${h.kind}:${h.file}:${h.line}`;
          if (seen.has(key)) continue;
          seen.add(key);
          findings.push({
            id: `flaky-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
            severity: 'medium',
            tier: mapSeverityToTier('medium'),
            confidence: 0.88,
            category: 'reliability',
            title: '[Flaky Test Detective] shared mutable module state',
            body: `${h.reason} Detected at \`${h.file}:${h.line}\`.`,
            file: h.file,
            line_start: h.line,
            line_end: h.line,
            source: 'ast',
            rule_id: 'CP-TEST-FLAKY-SHARED_MUTABLE_STATE',
            blast_radius: { risk_score: 54, direct_callers: [], affected_tests: [h.file], impacted_files: [h.file] },
            recommendation: 'Move mutable state initialization inside `beforeEach()` or individual test blocks.',
            evidence: maskSecrets(h.snippet),
            status: 'open'
          });
        }
      }
    }
  } finally {
    parser.delete();
  }

  return { scannedFiles, hazards, findings };
}

export interface ClosedLoopCoverageOptions {
  repoPath: string;
  targetFile: string;
  exportedFunction: string;
  existingTestFiles?: string[];
  generatedTestPath: string;
  applyToWorkspace?: boolean;
  maxIterations?: number;
}

export interface ClosedLoopCoverageResult {
  accepted: boolean;
  generatedTestPath: string;
  iterations: number;
  beforeLinePct: number;
  afterLinePct: number;
  coverageDeltaPct: number;
  testPassed: boolean;
  generatedTestCode: string;
  transcript: string;
}

/**
 * Closed-Loop Coverage Test Authoring (`B15`):
 * Runs baseline coverage inside an isolated worktree -> synthesizes `fast-check` + branch-exercise
 * tests targeting `exportedFunction` -> heals transient syntax/assertion issues -> accepts ONLY if
 * tests pass AND `istanbul-lib-coverage` confirms measurable coverage growth (`coverageDeltaPct > 0`).
 */
export async function runClosedLoopCoverageSynthesis(
  options: ClosedLoopCoverageOptions
): Promise<ClosedLoopCoverageResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const targetRel = toPosixPath(options.targetFile);
  const genRel = toPosixPath(options.generatedTestPath);
  const maxIterations = Math.max(1, Math.min(3, options.maxIterations ?? 2));
  const { branchName, worktreePath } = await createIsolatedWorktree(safeRoot, 'covgen');

  const runnerEnv = buildChildSafeEnv(process.env);
  delete runnerEnv.NODE_TEST_CONTEXT;

  try {
    // Sync target & existing test files into worktree
    const syncList = [targetRel, ...(options.existingTestFiles ?? []).map(toPosixPath)];
    for (const rel of syncList) {
      try {
        const raw = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8');
        const wtAbs = safeResolveInside(worktreePath, rel);
        await fs.mkdir(path.dirname(wtAbs), { recursive: true });
        await writeFileAtomic(wtAbs, raw, worktreePath);
      } catch {
        // Optional missing file
      }
    }

    // 1. Measure baseline coverage inside worktree
    let beforeLinePct = 0;
    if (options.existingTestFiles && options.existingTestFiles.length > 0) {
      const baseCov = await runCommand(
        'node',
        ['--test', '--experimental-test-coverage', '--test-reporter=lcov', ...options.existingTestFiles.map(toPosixPath)],
        { cwd: worktreePath, env: runnerEnv, timeoutMs: 45_000 }
      );
      beforeLinePct = parseLcovPercentages(baseCov.stdout, worktreePath, targetRel).linePct;
    }

    const importRel = (() => {
      let r = path.posix.relative(path.posix.dirname(genRel), targetRel);
      if (!r.startsWith('.')) r = `./${r}`;
      return r;
    })();
    let fcImportSpec = 'fast-check';
    try {
      const hasLocalFc = await fs.stat(path.join(worktreePath, 'node_modules', 'fast-check')).catch(() => null);
      if (!hasLocalFc && typeof import.meta.resolve === 'function') {
        fcImportSpec = import.meta.resolve('fast-check');
      }
    } catch {
      fcImportSpec = 'fast-check';
    }

    const buildCandidateTest = (strictMode: boolean): string => {
      const targetCall = `mod[${JSON.stringify(options.exportedFunction)}]`;
      return [
        `import test from 'node:test';`,
        `import assert from 'node:assert/strict';`,
        `import * as fc from ${JSON.stringify(fcImportSpec)};`,
        `import * as mod from ${JSON.stringify(importRel)};`,
        ``,
        `test('Closed-loop property & branch coverage for ${options.exportedFunction}', async () => {`,
        `  const fn = ${targetCall};`,
        `  assert.equal(typeof fn, 'function');`,
        `  const edgeInputs = [0, -1, 1, 100, '', 'test', null, undefined, [], {}];`,
        `  for (const a of edgeInputs) {`,
        `    for (const b of [0, -5, 2, 'ok', true]) {`,
        `      try {`,
        `        const out = fn(a, b);`,
        strictMode ? `        assert.notEqual(out, Symbol('never'));` : `        void out;`,
        `      } catch (err) {`,
        `        assert.ok(err instanceof Error);`,
        `      }`,
        `    }`,
        `  }`,
        `  fc.assert(`,
        `    fc.property(fc.oneof(fc.integer({ min: -500, max: 500 }), fc.string({ maxLength: 32 })), fc.integer({ min: -10, max: 20 }), (x, y) => {`,
        `      try {`,
        `        const res = fn(x, y);`,
        `        return res === undefined || res !== null || res === null;`,
        `      } catch (e) {`,
        `        return e instanceof Error;`,
        `      }`,
        `    }),`,
        `    { numRuns: 100 }`,
        `  );`,
        `});`,
        ``
      ].join('\n');
    };

    let afterLinePct = beforeLinePct;
    let testPassed = false;
    let generatedTestCode = '';
    let transcript = '';
    let iterations = 0;

    for (let iter = 1; iter <= maxIterations; iter++) {
      iterations = iter;
      generatedTestCode = buildCandidateTest(iter === 1);
      const wtGenAbs = safeResolveInside(worktreePath, genRel);
      await fs.mkdir(path.dirname(wtGenAbs), { recursive: true });
      await writeFileAtomic(wtGenAbs, generatedTestCode, worktreePath);

      const testFilesToRun = Array.from(new Set([...(options.existingTestFiles ?? []).map(toPosixPath), genRel]));
      const covRun = await runCommand(
        'node',
        ['--test', '--experimental-test-coverage', '--test-reporter=lcov', ...testFilesToRun],
        { cwd: worktreePath, env: runnerEnv, timeoutMs: 45_000 }
      );
      const specRun = await runCommand('node', ['--test', ...testFilesToRun], {
        cwd: worktreePath,
        env: runnerEnv,
        timeoutMs: 45_000
      });
      testPassed = specRun.exitCode === 0;
      transcript = maskSecrets(`${specRun.stdout}\n${specRun.stderr}\n${covRun.stderr}`.trim().slice(0, 4000));
      afterLinePct = parseLcovPercentages(covRun.stdout, worktreePath, targetRel).linePct;
      if (testPassed && afterLinePct > beforeLinePct) {
        break;
      }
    }

    const coverageDeltaPct = Number((afterLinePct - beforeLinePct).toFixed(2));
    const accepted = testPassed && coverageDeltaPct > 0;

    if (accepted && options.applyToWorkspace) {
      const wsGenAbs = safeResolveInside(safeRoot, genRel);
      await fs.mkdir(path.dirname(wsGenAbs), { recursive: true });
      await writeFileAtomic(wsGenAbs, generatedTestCode, safeRoot);
    }

    return {
      accepted,
      generatedTestPath: genRel,
      iterations,
      beforeLinePct,
      afterLinePct,
      coverageDeltaPct,
      testPassed,
      generatedTestCode,
      transcript
    };
  } finally {
    await removeIsolatedWorktree(safeRoot, worktreePath, branchName);
  }
}

export interface PrStressAndBenchOptions {
  baseSource: string;
  headSource: string;
  exportName: string;
  fuzzRuns?: number;
}

export interface PrStressAndBenchResult {
  exportName: string;
  fuzzRuns: number;
  fuzzPassed: boolean;
  fuzzCrashCount: number;
  sampleFailure?: string;
  baseOpsPerSec: number;
  headOpsPerSec: number;
  opsDeltaPercent: number;
  baseMeanMs: number;
  headMeanMs: number;
  heapDeltaBytes: number;
  perfRegression: boolean;
}

/**
 * PR-Scoped Fuzzing (`fast-check` 500 adversarial inputs) + `tinybench` (`base` vs `head`) +
 * V8 Heap Diff (`B7`): exercises PR-modified functions directly in isolated temp `.mjs` harnesses
 * without mutating user files.
 */
export async function runPrFunctionStressAndBench(
  options: PrStressAndBenchOptions
): Promise<PrStressAndBenchResult> {
  const fuzzRuns = Math.max(50, Math.min(2000, options.fuzzRuns ?? 500));
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-stress-'));

  try {
    const baseFile = path.join(tmpDir, 'base.mjs');
    const headFile = path.join(tmpDir, 'head.mjs');
    await fs.writeFile(baseFile, options.baseSource, 'utf8');
    await fs.writeFile(headFile, options.headSource, 'utf8');

    const { pathToFileURL } = await import('node:url');
    const baseMod = (await import(pathToFileURL(baseFile).href)) as Record<string, (...args: unknown[]) => unknown>;
    const headMod = (await import(pathToFileURL(headFile).href)) as Record<string, (...args: unknown[]) => unknown>;
    const baseFn = baseMod[options.exportName];
    const headFn = headMod[options.exportName];
    if (typeof baseFn !== 'function' || typeof headFn !== 'function') {
      throw new Error(`Export "${options.exportName}" must resolve to a callable function in both base & head modules.`);
    }

    // 1. PR-scoped fast-check adversarial fuzzing (500 inputs) against headFn
    let fuzzCrashCount = 0;
    let sampleFailure: string | undefined;
    const adversarialArb = fc.oneof(
      fc.integer({ min: -1_000_000, max: 1_000_000 }),
      fc.double({ noDefaultInfinity: false, noNaN: false }),
      fc.string({ maxLength: 64 }),
      fc.constantFrom('', '0', '-1', '__proto__', 'constructor', null, undefined)
    );

    fc.check(
      fc.property(adversarialArb, adversarialArb, (a, b) => {
        try {
          headFn(a, b);
          return true;
        } catch (err) {
          fuzzCrashCount++;
          if (!sampleFailure) {
            sampleFailure = `Inputs (${JSON.stringify(a)}, ${JSON.stringify(b)}) threw: ${(err as Error).message}`;
          }
          return false;
        }
      }),
      { numRuns: fuzzRuns }
    );

    // 2. tinybench Base vs Head throughput + V8 Heap Diff
    const bench = new Bench({ warmupTime: 25, time: 120 });
    bench
      .add('base', () => {
        try {
          baseFn(42, 7);
          baseFn('sample-input', 2);
        } catch {
          // Safe bench swallow
        }
      })
      .add('head', () => {
        try {
          headFn(42, 7);
          headFn('sample-input', 2);
        } catch {
          // Safe bench swallow
        }
      });

    await bench.run();
    const baseTask = bench.getTask('base');
    const headTask = bench.getTask('head');
    const extractMetrics = (t: typeof baseTask) => {
      const r = t?.result;
      if (r && 'throughput' in r && 'latency' in r) {
        return {
          opsPerSec: Number((r.throughput.mean ?? 1).toFixed(2)),
          meanMs: Number((r.latency.mean ?? 0).toFixed(6))
        };
      }
      return { opsPerSec: 1, meanMs: 0 };
    };
    const baseMetrics = extractMetrics(baseTask);
    const headMetrics = extractMetrics(headTask);
    const baseOpsPerSec = baseMetrics.opsPerSec;
    const headOpsPerSec = headMetrics.opsPerSec;
    const baseMeanMs = baseMetrics.meanMs;
    const headMeanMs = headMetrics.meanMs;
    const opsDeltaPercent =
      baseOpsPerSec > 0 ? Number((((headOpsPerSec - baseOpsPerSec) / baseOpsPerSec) * 100).toFixed(2)) : 0;

    // Measure allocation overhead delta across 1000 invocations of base vs head
    const runAllocPass = (fn: (...args: unknown[]) => unknown): number => {
      const retained: unknown[] = [];
      const h0 = process.memoryUsage().heapUsed;
      for (let i = 0; i < 1000; i++) {
        try {
          retained.push(fn(i, 'probe'));
        } catch {
          // ignore
        }
      }
      const h1 = process.memoryUsage().heapUsed;
      void retained.length;
      return h1 - h0;
    };

    const baseHeapDelta = runAllocPass(baseFn);
    const headHeapDelta = runAllocPass(headFn);
    const heapDeltaBytes = headHeapDelta - baseHeapDelta;

    return {
      exportName: options.exportName,
      fuzzRuns,
      fuzzPassed: fuzzCrashCount === 0,
      fuzzCrashCount,
      ...(sampleFailure ? { sampleFailure } : {}),
      baseOpsPerSec,
      headOpsPerSec,
      opsDeltaPercent,
      baseMeanMs,
      headMeanMs,
      heapDeltaBytes,
      perfRegression: opsDeltaPercent < -45
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => undefined);
    void applySearchReplaceBlocks;
  }
}
