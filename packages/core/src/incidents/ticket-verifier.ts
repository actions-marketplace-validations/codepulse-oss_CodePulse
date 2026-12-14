import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import nlp from 'compromise';
import { safeFetchWithSsrfPinning } from '../audit/ssrf-fetch.js';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface AcceptanceCriterion {
  id: string;
  source: string;
  requirement: string;
  keywords: string[];
  checked: boolean;
  satisfiedBy?: string;
}

export interface TicketConnectorConfig {
  provider: 'local-markdown' | 'github' | 'linear' | 'jira' | 'notion';
  airGapMode?: boolean;
  token?: string;
  endpointUrl?: string;
  issueRef?: string;
}

export interface TicketVerificationReport {
  totalCriteria: number;
  satisfiedCount: number;
  missingCount: number;
  criteria: AcceptanceCriterion[];
  findings: ReviewFinding[];
  blockedReason?: string;
}

function isAirGapEnforced(airGapMode?: boolean): boolean {
  return Boolean(airGapMode || process.env.CODEPULSE_OFFLINE === '1' || process.env.CODEPULSE_AIRGAP === '1');
}

/**
 * Extract structured Acceptance Criteria from local Markdown RFC/issue specs or remote issue text
 * using `compromise` + bullet/checkbox normalization (`B17`).
 */
export function extractAcceptanceCriteria(sourceName: string, rawText: string): AcceptanceCriterion[] {
  const criteria: AcceptanceCriterion[] = [];
  const seen = new Set<string>();
  const lines = rawText.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const checkbox = /^[-*][ \t]+\[( |x|X)\][ \t]+(\S[^\r\n]*)$/.exec(trimmed);
    const bullet = /^[-*][ \t]+(\S[^\r\n]*)$/.exec(trimmed);
    const candidate = checkbox?.[2] ?? bullet?.[1] ?? trimmed;
    const isChecked = checkbox ? checkbox[1]?.toLowerCase() === 'x' : false;

    const doc = nlp(candidate);
    const hasNormativeVerb = doc.match('(must|should|shall|require|enforce|return|reject|block|validate|support|prevent)').found;
    const hasAcPrefix = /^(?:AC[-_\s]?\d+|Requirement\s+\d+|Given\s+|When\s+|Then\s+)/i.test(candidate);
    if (!checkbox && !hasNormativeVerb && !hasAcPrefix) continue;
    if (candidate.length < 10 || candidate.length > 260) continue;

    const clean = candidate.replace(/`+/g, '').trim();
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    // Extract high-signal technical identifiers / endpoints / codes / domain nouns
    const tickTokens = Array.from(candidate.matchAll(/`([A-Za-z0-9_./:-]{2,50})`/g)).map((m) => m[1]!.toLowerCase());
    const statusCodes = Array.from(candidate.matchAll(/\b([45]\d\d|200|201|401|403|404|429)\b/g)).map((m) => m[1]!);
    const nouns = (doc.nouns().out('array') as string[])
      .flatMap((phrase) => phrase.toLowerCase().split(/\s+/))
      .map((w) => w.replace(/[^a-z0-9_-]/g, ''))
      .filter((w) => w.length >= 4 && !['that', 'this', 'must', 'should', 'system', 'user', 'feature', 'criteria'].includes(w));

    const keywords = Array.from(new Set([...tickTokens, ...statusCodes, ...nouns])).slice(0, 8);
    if (keywords.length === 0) continue;

    criteria.push({
      id: `ac-${crypto.createHash('sha1').update(`${sourceName}:${clean}`).digest('hex').slice(0, 8)}`,
      source: sourceName,
      requirement: clean,
      keywords,
      checked: isChecked
    });
  }

  return criteria;
}

/**
 * Fetch optional ticket/RFC text via Air-Gap-safe SSRF-pinned HTTPS connector
 * (strictly skipped & fails closed when `CODEPULSE_OFFLINE=1` or `airGapMode=true`).
 */
export async function fetchTicketAcceptanceText(cfg: TicketConnectorConfig): Promise<{
  text?: string;
  source: string;
  blockedReason?: string;
}> {
  if (cfg.provider === 'local-markdown' || !cfg.endpointUrl) {
    return { source: cfg.issueRef || 'local-rfc' };
  }
  if (isAirGapEnforced(cfg.airGapMode)) {
    return {
      source: cfg.issueRef || cfg.provider,
      blockedReason: `Outbound ${cfg.provider} ticket connector blocked by strict Air-Gap / CODEPULSE_OFFLINE policy.`
    };
  }
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (cfg.token) headers.Authorization = cfg.provider === 'github' ? `Bearer ${cfg.token}` : cfg.token;
  if (cfg.provider === 'notion') headers['Notion-Version'] = '2022-06-28';

  const res = await safeFetchWithSsrfPinning(cfg.endpointUrl, {
    method: 'GET',
    headers,
    timeoutMs: 8000,
    allowExplicitLoopback: false
  });
  const body = await res.text(200_000);
  if (res.status >= 400) {
    return { source: cfg.endpointUrl, blockedReason: `${cfg.provider} API returned HTTP ${res.status}` };
  }
  return { text: body, source: cfg.issueRef || cfg.endpointUrl };
}

/**
 * Verify extracted Acceptance Criteria from local Markdown specs/RFCs (or fetched ticket text)
 * against changed PR files / repository source code (`B17`).
 */
export async function verifyTicketAcceptanceCriteria(options: {
  repoPath: string;
  files: string[];
  changedDiffText?: string;
  ticketMarkdownTexts?: Array<{ source: string; text: string }>;
  connector?: TicketConnectorConfig;
}): Promise<TicketVerificationReport> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const specTexts: Array<{ source: string; text: string }> = [...(options.ticketMarkdownTexts ?? [])];
  let blockedReason: string | undefined;

  if (options.connector && options.connector.provider !== 'local-markdown') {
    const remote = await fetchTicketAcceptanceText(options.connector);
    if (remote.blockedReason) blockedReason = remote.blockedReason;
    else if (remote.text) specTexts.push({ source: remote.source, text: remote.text });
  }

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (/(?:^|\/)(?:docs\/rfcs?|rfcs?|specs?|tickets?)\/.*\.md$/i.test(posix)) {
      const content = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8').catch(() => '');
      if (content) specTexts.push({ source: posix, text: content });
    }
  }

  const allCriteria: AcceptanceCriterion[] = [];
  for (const sp of specTexts) {
    allCriteria.push(...extractAcceptanceCriteria(sp.source, sp.text));
  }

  if (allCriteria.length === 0) {
    return {
      totalCriteria: 0,
      satisfiedCount: 0,
      missingCount: 0,
      criteria: [],
      findings: [],
      ...(blockedReason ? { blockedReason } : {})
    };
  }

  const haystackPieces: Array<{ file: string; textLower: string }> = [];
  if (options.changedDiffText) {
    haystackPieces.push({ file: 'PR diff', textLower: options.changedDiffText.toLowerCase() });
  }
  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (!/\.(?:ts|tsx|js|jsx|py|go|sql|yaml|yml)$/i.test(posix)) continue;
    const raw = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8').catch(() => '');
    if (raw) haystackPieces.push({ file: posix, textLower: raw.toLowerCase() });
  }

  const findings: ReviewFinding[] = [];
  let satisfiedCount = 0;

  for (const crit of allCriteria) {
    let matchedFile: string | undefined;
    for (const h of haystackPieces) {
      const hits = crit.keywords.filter((kw) => h.textLower.includes(kw));
      const threshold = crit.keywords.length <= 2 ? crit.keywords.length : Math.max(2, Math.ceil(crit.keywords.length * 0.55));
      if (hits.length >= threshold) {
        matchedFile = h.file;
        break;
      }
    }

    if (matchedFile) {
      satisfiedCount++;
      crit.satisfiedBy = matchedFile;
    } else {
      findings.push({
        id: `tkt-${crypto.createHash('sha1').update(`${crit.source}:${crit.id}`).digest('hex').slice(0, 10)}`,
        severity: 'medium',
        tier: mapSeverityToTier('medium'),
        confidence: 0.82,
        category: 'logic',
        title: `[Ticket AC] Unimplemented acceptance criterion from "${crit.source}"`,
        body: `Requirement from \`${crit.source}\` could not be matched across PR/repo changes:\n\n> ${crit.requirement}\n\nExpected signal keywords: \`${crit.keywords.join('`, `')}\``,
        file: crit.source,
        line_start: 1,
        line_end: 1,
        source: 'ast',
        rule_id: 'CP-TICKET-MISSING-AC',
        blast_radius: { risk_score: 58, direct_callers: [], affected_tests: [], impacted_files: [crit.source] },
        recommendation: `Implement behavior satisfying "${crit.requirement}" and add verification tests before merge.`,
        status: 'open'
      });
    }
  }

  return {
    totalCriteria: allCriteria.length,
    satisfiedCount,
    missingCount: allCriteria.length - satisfiedCount,
    criteria: allCriteria,
    findings,
    ...(blockedReason ? { blockedReason } : {})
  };
}
