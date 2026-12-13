import {
  maskSecrets,
  toPosixPath,
  type AttributionConfig,
  type DiffFile,
  type ReviewFinding
} from '@codepulse-oss/core';

export const DEFAULT_MAX_INLINE_PR_COMMENTS = 25;
export const DEFAULT_MAX_PR_COMMENT_CHARS = 58_000;

export type PrReviewNoiseLevel = 'quiet' | 'standard';

export interface PrTokenMetrics {
  analyzedFiles: number;
  rawDiffTokens?: number;
  astSlicedTokens?: number;
  tokenSavingsPercent?: number;
}

export interface ExistingOpenPrCommentRef {
  path: string;
  line: number;
  body?: string;
}

export interface MapPrOptions {
  attribution?: Partial<AttributionConfig>;
  tokenMetrics?: PrTokenMetrics;
  maxInlineComments?: number;
  maxSummaryChars?: number;
  existingOpenComments?: ExistingOpenPrCommentRef[];
  owner?: string;
  repo?: string;
  commitSha?: string;
  reviewNoise?: PrReviewNoiseLevel;
  demotedRuleIds?: string[];
  isIncrementalDelta?: boolean;
  incrementalCommits?: string[];
  stackedParentPrNumber?: number;
  forceStructuredWalkthrough?: boolean;
  includeFinishingTouches?: boolean;
  includeSequenceDiagram?: boolean;
  repoLocalPath?: string;
}

export interface GitHubInlineComment {
  path: string;
  line: number;
  start_line?: number;
  side: 'RIGHT';
  body: string;
  findingId: string;
}

export interface MappedPrComments {
  inlineComments: GitHubInlineComment[];
  summaryFindings: ReviewFinding[];
  quietCollapsedCount: number;
  deduplicatedInlineCount: number;
  summaryBody: string;
  continuationBodies: string[];
  reviewEffortScore: number;
  estimatedMinutes: number;
  changeTypes: string[];
  structuredWalkthroughUsed: boolean;
}

export interface PrMetricsDiffFileInput {
  newPath: string;
  hunks: Array<{
    addedLines: unknown[];
    deletedLines: unknown[];
  }>;
}

export const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 100,
  high: 70,
  medium: 35,
  low: 10
};

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3
};

export function computeFindingPrPriority(finding: ReviewFinding, demotedRules?: Set<string>): number {
  const sevWeight = SEVERITY_WEIGHT[finding.severity] ?? 10;
  const externalReachable = finding.reachability === 'external_reachable' ? 25 : 0;
  const callerBonus = Math.min(40, (finding.blast_radius?.direct_callers?.length ?? 0) * 4);
  const confScore = Math.max(0, Math.min(1, finding.confidence ?? 0.75)) * 20;
  const demotionPenalty = finding.rule_id && demotedRules?.has(finding.rule_id) ? 55 : 0;
  return Number((sevWeight + externalReachable + callerBonus + confScore - demotionPenalty).toFixed(2));
}

export function isMinorNoiseFinding(
  finding: ReviewFinding,
  reviewNoise: PrReviewNoiseLevel,
  demotedRules?: Set<string>
): boolean {
  if (finding.rule_id && demotedRules?.has(finding.rule_id)) {
    return true;
  }
  if (reviewNoise === 'standard') {
    return false;
  }
  if (finding.severity === 'low') {
    return true;
  }
  if (finding.severity === 'medium' && (finding.category === 'style' || (finding.confidence ?? 0.75) < 0.78)) {
    return true;
  }
  return false;
}

export function computePrReviewMetrics(
  diffFiles: PrMetricsDiffFileInput[],
  findings: ReviewFinding[]
): { reviewEffortScore: number; estimatedMinutes: number; changeTypes: string[] } {
  const totalLines = diffFiles.reduce(
    (sum, df) => sum + df.hunks.reduce((hs, h) => hs + h.addedLines.length + h.deletedLines.length, 0),
    0
  );
  const blockers = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const raw = 1 + Math.min(2, Math.floor(totalLines / 150)) + Math.min(2, blockers);
  const reviewEffortScore = Math.max(1, Math.min(5, raw));
  const estimatedMinutes = Math.max(2, Math.min(60, Math.round(totalLines / 25) + blockers * 4 + reviewEffortScore * 2));

  const typeSet = new Set<string>();
  const paths = diffFiles.map((d) => toPosixPath(d.newPath).toLowerCase());
  if (findings.some((f) => f.category === 'security' || f.category === 'auth' || f.severity === 'critical')) typeSet.add('Security');
  if (findings.some((f) => f.category === 'logic' || f.category === 'reliability' || f.category === 'null-safety')) typeSet.add('Bugfix');
  if (paths.some((p) => /(?:test|spec)\./.test(p))) typeSet.add('Tests');
  if (paths.some((p) => /\.md$|docs\//.test(p))) typeSet.add('Docs');
  if (typeSet.size === 0 || diffFiles.length >= 2) typeSet.add('Refactor');

  return { reviewEffortScore, estimatedMinutes, changeTypes: Array.from(typeSet) };
}

export function computeReviewEffortScore(
  diffFiles: PrMetricsDiffFileInput[],
  findings: ReviewFinding[]
): number {
  return computePrReviewMetrics(diffFiles, findings).reviewEffortScore;
}

export function isLineInsideDiffHunks(diffFile: DiffFile, lineStart: number, lineEnd: number): boolean {
  return diffFile.hunks.some((h) => {
    if (h.newCount <= 0) return false;
    const hunkEnd = h.newStart + h.newCount - 1;
    return lineStart >= h.newStart && lineEnd <= hunkEnd;
  });
}

export function encodePosixPathSegments(posixPath: string): string {
  return toPosixPath(posixPath)
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

export function buildBlobPermalink(
  file: string,
  lineStart: number,
  lineEnd: number,
  opts?: { owner?: string; repo?: string; commitSha?: string }
): string {
  const cleanFile = toPosixPath(file);
  const coord = lineEnd > lineStart ? `${cleanFile}:${lineStart}-${lineEnd}` : `${cleanFile}:${lineStart}`;
  if (opts?.owner && opts?.repo && opts?.commitSha) {
    const anchor = lineEnd > lineStart ? `L${lineStart}-L${lineEnd}` : `L${lineStart}`;
    return `[\`${coord}\`](https://github.com/${encodeURIComponent(opts.owner)}/${encodeURIComponent(opts.repo)}/blob/${encodeURIComponent(opts.commitSha)}/${encodePosixPathSegments(cleanFile)}#${anchor})`;
  }
  return `\`${coord}\``;
}

export function buildIdeDeepLinks(
  file: string,
  lineStart: number,
  repoLocalPath?: string
): { codepulseUri: string; vscodeUri: string } {
  const cleanFile = toPosixPath(file).replace(/^\/+/, '');
  const line = Math.max(1, lineStart);
  const codepulseUri = `codepulse://open?file=${encodeURIComponent(cleanFile)}&line=${line}`;
  const fullPosix = repoLocalPath
    ? `${toPosixPath(repoLocalPath).replace(/\/+$/, '')}/${cleanFile}`
    : cleanFile;
  const normalizedFs = fullPosix.startsWith('/') ? fullPosix : `/${fullPosix}`;
  const vscodeUri = `vscode://file${normalizedFs.split('/').map((s, idx) => (idx === 0 ? s : encodeURIComponent(s))).join('/')}:${line}`;
  return { codepulseUri, vscodeUri };
}

export function extractValidatedGitHubSuggestion(
  rawPatch: string,
  finding: ReviewFinding,
  diffFile?: DiffFile
): { kind: 'suggestion' | 'diff'; content: string } | null {
  const cleaned = maskSecrets(rawPatch)
    .replace(/^```(?:diff|suggestion|ts|js|py|go|rust|[a-z0-9_-]+)?\s*\r?\n?/i, '')
    .replace(/\r?\n?```\s*$/i, '')
    .replace(/\r\n/g, '\n');

  if (!cleaned.trim() || cleaned.includes('```')) return null;

  if (cleaned.startsWith('diff --git ') || cleaned.startsWith('--- ') || cleaned.startsWith('@@ ')) {
    const lines = cleaned.split('\n');
    const hunkLines = lines.filter(
      (l) =>
        !l.startsWith('diff --git ') &&
        !l.startsWith('index ') &&
        !l.startsWith('--- ') &&
        !l.startsWith('+++ ') &&
        !l.startsWith('@@ ')
    );
    const hasDiffMarkers = hunkLines.some((l) => l.startsWith('+') || l.startsWith('-'));
    if (hasDiffMarkers) {
      const minusCount = hunkLines.filter((l) => l.startsWith('-')).length;
      const contextCount = hunkLines.filter((l) => l.startsWith(' ')).length;
      const targetSpan = Math.max(1, finding.line_end - finding.line_start + 1);
      if (minusCount > 0 && contextCount === 0 && minusCount === targetSpan) {
        const replacement = hunkLines
          .filter((l) => l.startsWith('+'))
          .map((l) => l.slice(1))
          .join('\n');
        if (!diffFile || isLineInsideDiffHunks(diffFile, finding.line_start, finding.line_end)) {
          return { kind: 'suggestion', content: replacement };
        }
      }
      return { kind: 'diff', content: cleaned.trim() };
    }
  }

  if (finding.line_end >= finding.line_start && (!diffFile || isLineInsideDiffHunks(diffFile, finding.line_start, finding.line_end))) {
    return { kind: 'suggestion', content: cleaned.trimEnd() };
  }
  return { kind: 'diff', content: cleaned.trim() };
}

export function isDuplicateOfExistingComment(
  finding: ReviewFinding,
  existingComments: ExistingOpenPrCommentRef[]
): boolean {
  if (existingComments.length === 0) return false;
  const targetPath = toPosixPath(finding.file);
  const needleId = finding.id.toLowerCase();
  const needleRule = (finding.rule_id || '').toLowerCase();
  const needleTitle = finding.title.toLowerCase().slice(0, 48);

  return existingComments.some((ex) => {
    if (toPosixPath(ex.path) !== targetPath) return false;
    if (Math.abs((ex.line || 0) - finding.line_end) > 3 && Math.abs((ex.line || 0) - finding.line_start) > 3) {
      return false;
    }
    const bodyLower = (ex.body || '').toLowerCase();
    if (!bodyLower) return true;
    return (
      bodyLower.includes(needleId) ||
      (Boolean(needleRule) && bodyLower.includes(needleRule)) ||
      (Boolean(needleTitle) && bodyLower.includes(needleTitle))
    );
  });
}
