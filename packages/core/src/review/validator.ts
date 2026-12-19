import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ReviewOutputSchema,
  mapSeverityToTier,
  type AstNodeRecord,
  type ExecutiveHealthScore,
  type FindingSeverity,
  type PatchCoverageSummary,
  type PipelineMetrics,
  type ReviewFinding,
  type ReviewOutput,
  type VerificationStatus
} from '../types/review.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { calibrateBayesianConfidence } from '../math/math-engine.js';
export { applySmtProofVerification } from '../audit/smt-proof-verifier.js';

export interface PositionValidationStats {
  inputCount: number;
  droppedDrift: number;
  clampedLines: number;
  deduplicated: number;
  corroboratedMerged?: number;
  filteredNoise: number;
}

export function inferFindingToolProvenance(f: ReviewFinding): string[] {
  if (f.corroborated_by && f.corroborated_by.length > 0) {
    return Array.from(new Set(f.corroborated_by));
  }
  const t = f.title || '';
  if (/^\[ast-grep\]/i.test(t)) return ['ast-grep'];
  if (/^\[oxlint\]/i.test(t)) return ['oxlint'];
  if (/^\[semgrep\]/i.test(t)) return ['semgrep'];
  if (/^\[gitleaks\]/i.test(t)) return ['gitleaks'];
  if (/^\[OSV CVE\]|^\[osv/i.test(t) || f.id.startsWith('osv-')) return ['osv-cve'];
  if (f.call_path && f.call_path.length > 0) return ['taint'];
  if (f.id.startsWith('uds-')) return ['domain-scanner'];
  if (f.source === 'ast' || /^\[codepulse-ast\]/i.test(t)) return ['codepulse-ast'];
  if (f.source === 'sast') return ['codepulse-sast'];
  if (f.source === 'debate') return f.debate?.status === 'agreed' ? ['agent-1', 'agent-2'] : ['agent-1'];
  if (f.source === 'ai' || f.source === 'ultrareview' || f.source === 'adversarial') return ['agent-1'];
  return ['codepulse-hybrid'];
}

const ROOT_CAUSE_FAMILIES: Array<{ name: string; re: RegExp }> = [
  { name: 'sqli', re: /\b(?:sql[ -]?injection|sqli|cwe-89|unparameterized|raw sql)\b/i },
  { name: 'cmdi', re: /\b(?:command[ -]?injection|shell execution|execsync|cwe-78)\b/i },
  { name: 'xss', re: /\b(?:xss|cross-site scripting|dangerouslysetinnerhtml|innerhtml|outerhtml|cwe-79)\b/i },
  { name: 'ssrf', re: /\b(?:ssrf|server-side request|cwe-918)\b/i },
  { name: 'path-traversal', re: /\b(?:path traversal|zip-slip|directory traversal|cwe-22)\b/i },
  { name: 'auth-missing', re: /\b(?:unauthenticated|missing auth|without auth|server action|lack.*auth|cwe-306|cwe-862)\b/i },
  { name: 'idor', re: /\b(?:idor|insecure direct object|tenant|cwe-639)\b/i },
  { name: 'secret', re: /\b(?:hardcoded secret|api key|private key|token leaked|gitleaks|cwe-798)\b/i },
  { name: 'reentrancy', re: /\b(?:reentrancy|cwe-841)\b/i },
  { name: 'eval', re: /\b(?:eval\(|dynamic code|new function|cwe-94|cwe-95)\b/i },
  { name: 'empty-catch', re: /(?:cp-ast-empty-catch|cp-rel-001|empty\s+`?catch|silently swallows.*(?:error|exception)|cwe-390)/i },
  { name: 'proto-pollution', re: /(?:cp-ast-proto-pollute|cp-sec-proto-001|prototype pollution|cwe-1321)/i },
  { name: 'open-redirect', re: /(?:cp-sec-open-redirect|open redirect|cwe-601)/i },
  { name: 'timing-compare', re: /(?:cp-ast-timing-compare|non-constant-time|timing.?safe|cwe-208)/i },
  { name: 'unawaited-mutation', re: /(?:cp-ast-unawaited-mutation|unawaited.*mutation|floating promise)/i },
  { name: 'weak-random', re: /(?:cp-sharp-rand|math\.random.*(?:token|secret|otp)|cwe-338)/i },
  { name: 'pii-leak', re: /(?:cp-pii-|ropa pii flow|cwe-359)/i },
  { name: 'redos', re: /(?:cp-sec-redos|redos|super-linear backtracking|cwe-1333)/i },
  { name: 'missing-alt', re: /(?:cp-seo-007|missing.*`?alt`?)/i },
  { name: 'missing-title', re: /(?:cp-seo-001|cp-seo-022|missing.*<title>|empty.*<title>)/i },
  { name: 'missing-rate-limit', re: /(?:cp-sec-ratelimit|missing.*rate.?limit|cwe-770)/i }
];

const HIGH_SIGNAL_RULE_RE =
  /^(?:CP-(?:SEC|AST-SQLI|AST-XSS|AST-CMD|AST-PATH|AST-SSRF|AST-PROTO|AST-TIMING|AST-EVAL|SQL|PII|SECRET|SHARP-RAND|SUPPLY|TRACKED-ENV|OSV)|GITLEAKS|OSV-|CVE-)/i;

const CRITICAL_PATH_RE =
  /(?:^|\/)(?:auth|pay|payment|billing|stripe|wallet|ledger|checkout|refund|db|database|sql|migrations?|security|crypto|webhook|api)\b/i;

/**
 * Classify whether a finding is AI-verified, high-signal static-verified, or an unverified heuristic.
 */
export function classifyFindingVerificationStatus(f: ReviewFinding): VerificationStatus {
  if (f.verificationStatus) return f.verificationStatus;
  if (f.debate?.status === 'refuted') return 'refuted';
  if (f.debate?.status === 'agreed') return 'ai_verified';
  if (f.debate?.status === 'contested') return 'contested';
  if (f.cveId || f.cisaKev || f.id.startsWith('osv-') || f.id.startsWith('pii-')) return 'static_verified';
  if (f.rule_id && HIGH_SIGNAL_RULE_RE.test(f.rule_id)) return 'static_verified';
  if (f.cwe && /^CWE-(?:22|78|79|89|94|95|306|359|502|601|798|862|863|918|1321)$/i.test(f.cwe)) {
    return 'static_verified';
  }
  return 'unverified';
}

export function isCriticalPathFile(relFile: string): boolean {
  return CRITICAL_PATH_RE.test(toPosixPath(relFile));
}

export function computeExecutiveHealthScore(
  findings: ReviewFinding[],
  seoScore?: number,
  geoScore?: number
): ExecutiveHealthScore {
  const active = findings.filter((f) => f.status !== 'dismissed' && f.status !== 'verified_fixed');
  const penalty = (items: ReviewFinding[]) =>
    items.reduce(
      (sum, f) =>
        sum +
        (f.severity === 'critical' ? 24 : f.severity === 'high' ? 12 : f.severity === 'medium' ? 5 : 2),
      0
    );
  const clamp = (v: number) => Math.max(0, Math.min(100, Math.round(v)));

  const secItems = active.filter(
    (f) =>
      (f.category === 'security' || f.category === 'auth' || f.category === 'llm-security' || f.category === 'iac-docker') &&
      !f.rule_id?.startsWith('CP-PII-')
  );
  const privacyItems = active.filter((f) => Boolean(f.rule_id?.startsWith('CP-PII-') || f.cwe === 'CWE-359'));
  const relItems = active.filter((f) => f.category === 'reliability' || f.category === 'concurrency' || f.category === 'null-safety');
  const perfItems = active.filter((f) => f.category === 'performance');
  const archItems = active.filter((f) => f.category === 'architecture' || f.category === 'dead-code' || f.category === 'migration-drift');

  const security = clamp(100 - penalty(secItems));
  const privacy = clamp(100 - penalty(privacyItems));
  const reliability = clamp(100 - penalty(relItems));
  const performance = clamp(100 - penalty(perfItems));
  const architecture = clamp(100 - penalty(archItems));
  const seoGeoCombined =
    seoScore !== undefined && geoScore !== undefined
      ? clamp((seoScore + geoScore) / 2)
      : seoScore !== undefined
        ? clamp(seoScore)
        : geoScore !== undefined
          ? clamp(geoScore)
          : clamp(100 - penalty(active.filter((f) => f.category === 'seo' || f.category === 'geo')));

  const overall = clamp(
    security * 0.3 +
      privacy * 0.15 +
      reliability * 0.15 +
      performance * 0.12 +
      seoGeoCombined * 0.14 +
      architecture * 0.14
  );

  return { overall, security, privacy, reliability, performance, seoGeo: seoGeoCombined, architecture };
}

/**
 * Central canonical deduplication & signal-aggregation pass keyed by
 * `(normalizedPath, lineRange, canonicalRuleFamily / CWE)`.
 */
export function deduplicateCanonicalFindings(
  candidates: ReviewFinding[]
): { findings: ReviewFinding[]; deduplicatedCount: number } {
  const isCanonicalBuiltinRule = (rid?: string) =>
    Boolean(rid && /^CP-(?:SQL|XSS|AUTH|CMD|FIN|SEC|CONC|PII)-/i.test(rid));
  const isCanonicalAstRule = (rid?: string) =>
    Boolean(rid && /^CP-AST-(?:SQLI|XSS|CMD|PATH|SSRF)-/i.test(rid));
  const ruleRank = (rid?: string) => (isCanonicalBuiltinRule(rid) ? 2 : isCanonicalAstRule(rid) ? 1 : 0);
  const deduped: ReviewFinding[] = [];
  let deduplicatedCount = 0;

  const sorted = [...candidates]
    .map((f) => ({ ...f, file: toPosixPath(f.file) }))
    .sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        ruleRank(b.rule_id) - ruleRank(a.rule_id) ||
        b.confidence - a.confidence
    );

  for (const item of sorted) {
    const itemFamily = extractRootCauseFamily(item);
    const duplicate = deduped.find((existing) => {
      if (existing.file !== item.file) return false;
      const lineDist = Math.min(
        Math.abs(existing.line_start - item.line_start),
        existing.line_start <= item.line_end && item.line_start <= existing.line_end ? 0 : Math.abs(existing.line_start - item.line_start)
      );
      if (existing.rule_id && item.rule_id && existing.rule_id === item.rule_id && lineDist <= 3) {
        return true;
      }
      if (lineDist > 3) return false;
      if (existing.cwe && item.cwe && existing.cwe.toUpperCase() === item.cwe.toUpperCase()) {
        return true;
      }
      const existingFamily = extractRootCauseFamily(existing);
      if (existingFamily && itemFamily && existingFamily === itemFamily) {
        return true;
      }
      return (
        existing.category === item.category &&
        existing.title.toLowerCase() === item.title.toLowerCase()
      );
    });
    if (duplicate) {
      deduplicatedCount++;
      const mergedTools = Array.from(
        new Set([...inferFindingToolProvenance(duplicate), ...inferFindingToolProvenance(item)])
      );
      duplicate.corroborated_by = mergedTools;
      if (!isCanonicalBuiltinRule(duplicate.rule_id) && isCanonicalBuiltinRule(item.rule_id)) {
        duplicate.rule_id = item.rule_id;
      }
      if (mergedTools.length > 1 || duplicate.epssScore || duplicate.cisaKev || duplicate.reachability) {
        duplicate.confidence = calibrateBayesianConfidence({
          baseConfidence: Math.max(duplicate.confidence, item.confidence),
          corroboratedCount: mergedTools.length,
          reachability: duplicate.reachability ?? item.reachability,
          epssScore: duplicate.epssScore ?? item.epssScore,
          cisaKev: Boolean(duplicate.cisaKev || item.cisaKev)
        });
      }
      if (SEVERITY_ORDER[item.severity] > SEVERITY_ORDER[duplicate.severity]) {
        duplicate.severity = item.severity;
        duplicate.tier = mapSeverityToTier(item.severity);
      }
      if (item.verificationStatus === 'ai_verified' || duplicate.verificationStatus === 'ai_verified') {
        duplicate.verificationStatus = 'ai_verified';
      } else if (item.verificationStatus === 'static_verified' || duplicate.verificationStatus === 'static_verified') {
        duplicate.verificationStatus = 'static_verified';
      }
      if (!duplicate.patch_suggestion && item.patch_suggestion) duplicate.patch_suggestion = item.patch_suggestion;
      if (!duplicate.cwe && item.cwe) duplicate.cwe = item.cwe;
      if (!duplicate.cveId && item.cveId) duplicate.cveId = item.cveId;
      if ((!duplicate.call_path || duplicate.call_path.length === 0) && item.call_path?.length) {
        duplicate.call_path = item.call_path;
      }
      if (!duplicate.evidence && item.evidence) duplicate.evidence = item.evidence;
      if (!duplicate.debate && item.debate) duplicate.debate = item.debate;
      continue;
    }
    deduped.push(item);
  }

  return { findings: deduped, deduplicatedCount };
}

function extractRootCauseFamily(f: ReviewFinding): string | null {
  const hay = `${f.cwe || ''} ${f.rule_id || ''} ${f.title} ${f.category}`;
  for (const fam of ROOT_CAUSE_FAMILIES) {
    if (fam.re.test(hay)) return fam.name;
  }
  return null;
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

/**
 * Deterministic Position-Drift Validator & Reflection Filter (`open-code-review` pattern):
 * 1. Verifies every finding's `file` exists in the workspace (never fabricate files).
 * 2. Verifies `line_start` / `line_end` exist inside the real file line bounds.
 * 3. Verifies optional `symbol` exists in the file or AST nodes near that range.
 * 4. Deduplicates overlapping findings and filters noisy low-confidence nitpicks.
 */
export async function validateAndFilterFindings(
  repoPath: string,
  candidates: ReviewFinding[],
  options: {
    astNodes?: AstNodeRecord[];
    minSeverity?: FindingSeverity;
    minConfidence?: number;
    validFiles?: Set<string>;
  } = {}
): Promise<{ findings: ReviewFinding[]; stats: PositionValidationStats }> {
  const {
    astNodes = [],
    minSeverity = 'low',
    minConfidence = 0.55,
    validFiles
  } = options;

  const stats: PositionValidationStats = {
    inputCount: candidates.length,
    droppedDrift: 0,
    clampedLines: 0,
    deduplicated: 0,
    corroboratedMerged: 0,
    filteredNoise: 0
  };

  const fileLineCache = new Map<string, string[]>();
  const astByFile = new Map<string, AstNodeRecord[]>();
  for (const node of astNodes) {
    const arr = astByFile.get(node.file) ?? [];
    arr.push(node);
    astByFile.set(node.file, arr);
  }

  const verified: ReviewFinding[] = [];
  const safeRoot = resolveSafeDirectory(repoPath);

  for (const raw of candidates) {
    const file = toPosixPath(raw.file);
    if (validFiles && !validFiles.has(file)) {
      stats.droppedDrift++;
      continue;
    }

    let lines = fileLineCache.get(file);
    if (!lines) {
      try {
        const absFile = safeResolveInside(safeRoot, file);
        const text = await fs.readFile(absFile, 'utf8');
        lines = text.split(/\r?\n/);
        fileLineCache.set(file, lines);
      } catch {
        stats.droppedDrift++;
        continue;
      }
    }

    const totalLines = Math.max(1, lines.length);
    if (raw.line_start > totalLines + 5) {
      // Unrecoverable coordinate drift
      stats.droppedDrift++;
      continue;
    }

    let lineStart = Math.max(1, Math.min(raw.line_start, totalLines));
    let lineEnd = Math.max(lineStart, Math.min(raw.line_end, totalLines));
    if (lineStart !== raw.line_start || lineEnd !== raw.line_end) {
      stats.clampedLines++;
    }

    // Verify symbol presence if AI cited a specific symbol name
    if (raw.symbol && raw.source === 'ai') {
      const windowText = lines.slice(Math.max(0, lineStart - 6), Math.min(totalLines, lineEnd + 6)).join('\n');
      const fileAst = astByFile.get(file) ?? [];
      const inAst = fileAst.some((n) => n.name === raw.symbol);
      if (!windowText.includes(raw.symbol) && !inAst && raw.confidence < 0.85) {
        stats.droppedDrift++;
        continue;
      }
    }

    // Drop refuted debate findings or low-confidence noise
    if (raw.debate?.status === 'refuted') {
      stats.filteredNoise++;
      continue;
    }
    if (raw.confidence < minConfidence && raw.source !== 'sast') {
      stats.filteredNoise++;
      continue;
    }
    if (SEVERITY_ORDER[raw.severity] < SEVERITY_ORDER[minSeverity]) {
      stats.filteredNoise++;
      continue;
    }

    verified.push({
      ...raw,
      file,
      line_start: lineStart,
      line_end: lineEnd,
      tier: raw.tier ?? mapSeverityToTier(raw.severity),
      corroborated_by: inferFindingToolProvenance(raw),
      title: maskSecrets(raw.title),
      body: maskSecrets(raw.body),
      recommendation: maskSecrets(raw.recommendation),
      patch_suggestion: raw.patch_suggestion ? maskSecrets(raw.patch_suggestion) : undefined,
      evidence: raw.evidence ? maskSecrets(raw.evidence) : undefined
    });
  }

  const { findings: deduped, deduplicatedCount } = deduplicateCanonicalFindings(verified);
  stats.deduplicated = deduplicatedCount;
  stats.corroboratedMerged = deduplicatedCount;

  return { findings: deduped, stats };
}

/**
 * Build and validate a strict `ReviewOutput` object matching `review-output.schema.json`.
 */
export function buildValidatedReviewOutput(
  summary: string,
  findings: ReviewFinding[],
  nextSteps: string[] = [],
  extras?: {
    seoScore?: number;
    geoScore?: number;
    coverageSummary?: PatchCoverageSummary;
    pipelineMetrics?: PipelineMetrics;
  }
): ReviewOutput {
  const annotatedFindings = findings.map((f) => ({
    ...f,
    verificationStatus: classifyFindingVerificationStatus(f)
  }));
  const active = annotatedFindings.filter((f) => f.status !== 'verified_fixed' && f.status !== 'dismissed');
  const isDegraded =
    extras?.pipelineMetrics?.scanStatus === 'partial' || extras?.pipelineMetrics?.scanStatus === 'degraded';

  const blockingFindings = active.filter((f) => {
    if (f.severity !== 'critical' && f.severity !== 'high') return false;
    // When AI verification is degraded/partial, NEVER hard-block the Merge Gate solely on
    // unverified low-signal static heuristics — still block genuine high-signal security/PII/CVE risks.
    if (isDegraded && f.verificationStatus === 'unverified') return false;
    return true;
  });

  const blockersCount = blockingFindings.filter((f) => f.severity === 'critical').length;
  const highCount = blockingFindings.filter((f) => f.severity === 'high').length;
  const unverifiedHighCount = active.filter(
    (f) => (f.severity === 'critical' || f.severity === 'high') && f.verificationStatus === 'unverified'
  ).length;
  const gatePassed = blockersCount === 0 && highCount === 0;

  const reason = gatePassed
    ? isDegraded && unverifiedHighCount > 0
      ? `No verified Critical/High blockers (${unverifiedHighCount} unverified heuristic finding(s) deferred due to partial/degraded AI verification).`
      : 'No open Critical or High severity blockers detected.'
    : `${blockersCount} Critical and ${highCount} High severity verified/high-signal open finding(s) require resolution.`;

  const output: ReviewOutput = {
    verdict: gatePassed ? 'approve' : 'needs-attention',
    summary: maskSecrets(summary),
    merge_gate: {
      passed: gatePassed,
      blockers_count: blockersCount,
      high_count: highCount,
      ...(unverifiedHighCount > 0 ? { unverified_high_count: unverifiedHighCount } : {}),
      ...(isDegraded ? { degraded: true } : {}),
      reason
    },
    findings: annotatedFindings,
    next_steps: nextSteps.length > 0
      ? nextSteps
      : gatePassed
        ? isDegraded
          ? ['AI verification was partial/degraded — re-run scan once provider recovers to confirm unverified heuristics.']
          : ['All merge gate checks passed. Ready to merge or continue.']
        : ['Resolve all Critical/High blockers and run `revalidate` to confirm fixes.'],
    ...(extras?.seoScore !== undefined ? { seoScore: extras.seoScore } : {}),
    ...(extras?.geoScore !== undefined ? { geoScore: extras.geoScore } : {}),
    ...(extras?.coverageSummary?.detected
      ? {
          patchCoveragePercent: extras.coverageSummary.patchCoveragePercent,
          coverageSummary: extras.coverageSummary
        }
      : {}),
    ...(extras?.pipelineMetrics ? { pipelineMetrics: extras.pipelineMetrics } : {})
  };

  return ReviewOutputSchema.parse(output);
}
