import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import type * as IstanbulType from 'istanbul-lib-coverage';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

const require = createRequire(import.meta.url);
const istanbul = require('istanbul-lib-coverage') as typeof IstanbulType;

export interface CoveragePriorityStats {
  loaded: boolean;
  source?: string;
  filesWithCoverage: number;
  testedFindings: number;
  untestedFindings: number;
}

function parseLcovToIstanbulData(lcovText: string, repoRoot: string): IstanbulType.CoverageMapData {
  const data: IstanbulType.CoverageMapData = {};
  let currentFile = '';
  let lineCounts: Record<string, number> = {};
  let stmtMap: Record<string, { start: { line: number; column: number }; end: { line: number; column: number } }> = {};

  const flushRecord = () => {
    if (!currentFile) return;
    const rel = toPosixPath(path.isAbsolute(currentFile) ? path.relative(repoRoot, currentFile) : currentFile).replace(/^\.\//, '');
    if (!rel) return;
    data[rel] = {
      path: rel,
      statementMap: { ...stmtMap },
      fnMap: {},
      branchMap: {},
      s: { ...lineCounts },
      f: {},
      b: {}
    };
  };

  for (const rawLine of lcovText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('SF:')) {
      currentFile = line.slice(3).trim();
      lineCounts = {};
      stmtMap = {};
    } else if (line.startsWith('DA:')) {
      const [lineNumStr, countStr] = line.slice(3).split(',');
      const ln = Number(lineNumStr);
      const count = Number(countStr ?? 0);
      if (Number.isFinite(ln) && ln > 0) {
        const key = String(ln);
        stmtMap[key] = { start: { line: ln, column: 0 }, end: { line: ln, column: 80 } };
        lineCounts[key] = Number.isFinite(count) ? count : 0;
      }
    } else if (line === 'end_of_record') {
      flushRecord();
      currentFile = '';
    }
  }
  if (currentFile) flushRecord();
  return data;
}

/**
 * Ingest local repository test coverage artifacts (`coverage/coverage-final.json`,
 * `coverage/lcov.info`) using `istanbul-lib-coverage` to boost risk priority on
 * untested (`0%`) reachable paths while clearly marking covered vs uncovered status (`B7` + `A10`).
 */
export async function applyCoverageWeightedPriority(
  repoPath: string,
  findings: ReviewFinding[]
): Promise<{ findings: ReviewFinding[]; stats: CoveragePriorityStats }> {
  if (findings.length === 0) {
    return {
      findings,
      stats: { loaded: false, filesWithCoverage: 0, testedFindings: 0, untestedFindings: 0 }
    };
  }
  const safeRoot = resolveSafeDirectory(repoPath);
  const jsonCandidates = ['coverage/coverage-final.json', 'coverage-final.json'];
  const lcovCandidates = ['coverage/lcov.info', 'lcov.info'];

  let covMap: IstanbulType.CoverageMap | null = null;
  let source = '';

  for (const rel of jsonCandidates) {
    try {
      const raw = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8');
      const parsed = JSON.parse(raw) as IstanbulType.CoverageMapData;
      const normalized: IstanbulType.CoverageMapData = {};
      for (const [k, v] of Object.entries(parsed)) {
        const relKey = toPosixPath(path.isAbsolute(k) ? path.relative(safeRoot, k) : k).replace(/^\.\//, '');
        normalized[relKey] = { ...v, path: relKey };
      }
      covMap = istanbul.createCoverageMap(normalized);
      source = rel;
      break;
    } catch {
      // try next
    }
  }

  if (!covMap) {
    for (const rel of lcovCandidates) {
      try {
        const raw = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8');
        const mapData = parseLcovToIstanbulData(raw, safeRoot);
        if (Object.keys(mapData).length > 0) {
          covMap = istanbul.createCoverageMap(mapData);
          source = rel;
          break;
        }
      } catch {
        // try next
      }
    }
  }

  if (!covMap || covMap.files().length === 0) {
    return {
      findings,
      stats: { loaded: false, filesWithCoverage: 0, testedFindings: 0, untestedFindings: 0 }
    };
  }

  const covFiles = covMap.files();
  let testedFindings = 0;
  let untestedFindings = 0;

  const updated = findings.map((f) => {
    const posix = toPosixPath(f.file).replace(/^\.\//, '');
    const matchedKey = covFiles.find(
      (cf) => cf === posix || cf.endsWith(`/${posix}`) || posix.endsWith(`/${cf}`)
    );
    if (!matchedKey) return f;

    const fc = covMap!.fileCoverageFor(matchedKey);
    const lineCov = fc.getLineCoverage();
    const filePct = fc.toSummary().lines.pct;
    const hitCount = lineCov[f.line_start];
    const isLineUntested = hitCount === 0 || (hitCount === undefined && filePct === 0);
    const isTested = typeof hitCount === 'number' && hitCount > 0;

    if (isLineUntested) {
      untestedFindings++;
      const boostedScore = Math.min(100, (f.blast_radius?.risk_score ?? 40) + (f.reachability === 'external_reachable' ? 18 : 12));
      const promotedSeverity =
        f.severity === 'medium' && boostedScore >= 80 && f.reachability === 'external_reachable'
          ? 'high'
          : f.severity;
      const covNote = `\n\n> **Test Coverage Priority:** 0% execution on \`${posix}:${f.line_start}\` (file line coverage: ${filePct.toFixed(0)}%) — prioritized due to lack of automated test coverage.`;
      return {
        ...f,
        severity: promotedSeverity,
        tier: mapSeverityToTier(promotedSeverity),
        body: f.body.includes('Test Coverage Priority:') ? f.body : `${f.body}${covNote}`,
        blast_radius: {
          ...f.blast_radius,
          risk_score: boostedScore
        }
      };
    }

    if (isTested) {
      testedFindings++;
      const covNote = `\n\n> **Test Coverage Status:** Line \`${posix}:${f.line_start}\` executed in test suite (${hitCount} hit(s), file ${filePct.toFixed(0)}% covered).`;
      return {
        ...f,
        body: f.body.includes('Test Coverage Status:') ? f.body : `${f.body}${covNote}`
      };
    }

    return f;
  });

  // Sort untested critical/high findings ahead when equal priority
  updated.sort((a, b) => (b.blast_radius?.risk_score ?? 0) - (a.blast_radius?.risk_score ?? 0));

  return {
    findings: updated,
    stats: {
      loaded: true,
      source,
      filesWithCoverage: covFiles.length,
      testedFindings,
      untestedFindings
    }
  };
}
