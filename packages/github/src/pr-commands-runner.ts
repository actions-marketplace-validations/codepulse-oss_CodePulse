import fs from 'node:fs/promises';
import path from 'node:path';
import {
  applyCoverageWeightedPriority,
  computeDeterministicEmbedding,
  cosineSimilarityFloat32,
  evaluateConstitutionRules,
  maskSecrets,
  parseUnifiedDiff,
  runCicdOptimizerAudit,
  safeResolveInside,
  syncRepoConstitution,
  toPosixPath,
  validateCommitOrPrTitle,
  verifyTicketAcceptanceCriteria,
  type CodePulseDatabase,
  type ReviewFinding,
  type ReviewOutput
} from '@codepulse-oss/core';
import {
  buildPrSequenceDiagramMermaid,
  buildStructuredWalkthroughMarkdown
} from './diff/annotation-builder.js';
import { computePrReviewMetrics } from './diff/patch-parser.js';

export interface PrChecksReport {
  markdown: string;
  passed: boolean;
  constitutionViolations: number;
  commitlintValid: boolean;
  cicdIssues: number;
  missingAcceptanceCriteria: number;
  coverageLoaded: boolean;
}

/**
 * `/describe` command executor: builds PR summary, structured walkthrough (chapterized at 30+ files),
 * effort score, and a Mermaid `sequenceDiagram` across modified modules.
 */
export function buildPrDescribeReply(options: {
  prTitle?: string;
  prDiffText: string;
  findings?: ReviewFinding[];
  aiSummary?: string;
}): string {
  const diffFiles = parseUnifiedDiff(options.prDiffText);
  const findings = options.findings ?? [];
  const metrics = computePrReviewMetrics(diffFiles, findings);
  const walkthrough = buildStructuredWalkthroughMarkdown(diffFiles, findings, diffFiles.length >= 30);
  const sequenceLines = buildPrSequenceDiagramMermaid(diffFiles, findings);

  const lines: string[] = [
    '### CodePulse PR Description & Sequence Architecture',
    '',
    options.prTitle ? `**Title:** ${maskSecrets(options.prTitle)}` : '',
    `**Files Changed:** ${diffFiles.length} | **Effort:** ${metrics.reviewEffortScore}/5 (~${metrics.estimatedMinutes} min) | **Types:** ${metrics.changeTypes.map((t) => `\`${t}\``).join(' ')}`,
    ''
  ].filter(Boolean);

  if (options.aiSummary?.trim()) {
    lines.push(maskSecrets(options.aiSummary.trim()), '');
  }

  if (sequenceLines.length > 0) {
    lines.push(...sequenceLines);
  } else if (diffFiles.length > 0) {
    const firstFile = toPosixPath(diffFiles[0]!.newPath);
    lines.push('```mermaid', 'sequenceDiagram', `  participant Caller as PR Entrypoint`, `  participant Target as ${firstFile.replace(/[^A-Za-z0-9_./-]/g, '')}`, '  Caller->>+Target: Execute changed handler', '  Target-->>-Caller: Verified result', '```', '');
  }

  if (walkthrough.lines.length > 0) {
    lines.push(...walkthrough.lines);
  }

  return lines.join('\n');
}

/**
 * `/checks` command executor: aggregates Repo Constitution, Commitlint PR title check,
 * Coverage Priority stats, CI/CD Workflow SHA Optimizer, and Ticket Acceptance Criteria.
 */
export async function buildPrChecksReply(options: {
  repoPath: string;
  changedFiles: string[];
  prTitle?: string;
  prDiffText?: string;
  findings?: ReviewFinding[];
  ticketMarkdownTexts?: Array<{ source: string; text: string }>;
}): Promise<PrChecksReport> {
  const { repoPath, changedFiles, prTitle = 'feat(pr): update', prDiffText = '', findings = [] } = options;

  const [syncedConst, commitlintRes, cicdFindings, covRes, ticketRes] = await Promise.all([
    syncRepoConstitution({ repoPath }).catch(() => null),
    validateCommitOrPrTitle({ repoPath, message: prTitle }),
    runCicdOptimizerAudit({ repoPath, files: changedFiles }).catch(() => [] as ReviewFinding[]),
    applyCoverageWeightedPriority(repoPath, findings).catch(() => ({
      findings,
      stats: { loaded: false, filesWithCoverage: 0, testedFindings: 0, untestedFindings: 0 }
    })),
    verifyTicketAcceptanceCriteria({
      repoPath,
      files: changedFiles,
      changedDiffText: prDiffText,
      ticketMarkdownTexts: options.ticketMarkdownTexts
    }).catch(() => ({
      totalCriteria: 0,
      satisfiedCount: 0,
      missingCount: 0,
      criteria: [],
      findings: []
    }))
  ]);

  const constEval = syncedConst
    ? await evaluateConstitutionRules({ repoPath, files: changedFiles, rules: syncedConst.constitution.rules }).catch(() => ({
        findings: [] as ReviewFinding[],
        evaluatedRules: 0,
        elapsedMs: 0
      }))
    : { findings: [] as ReviewFinding[], evaluatedRules: 0, elapsedMs: 0 };

  const constitutionViolations = constEval.findings.length;
  const cicdIssues = cicdFindings.length;
  const missingAcceptanceCriteria = ticketRes.missingCount;
  const passed = constitutionViolations === 0 && commitlintRes.valid && missingAcceptanceCriteria === 0;

  const lines: string[] = [
    `### CodePulse PR Preflight Checks — ${passed ? 'PASS' : 'NEEDS ATTENTION'}`,
    '',
    '| Check | Status | Details |',
    '| --- | :---: | --- |',
    `| **Repo Constitution** | ${constitutionViolations === 0 ? 'PASS' : 'FAIL'} | ${constitutionViolations} violation(s) across ${constEval.evaluatedRules} compiled rule(s) |`,
    `| **Commitlint PR Title** | ${commitlintRes.valid ? 'PASS' : 'WARN'} | \`${maskSecrets(prTitle).slice(0, 72)}\`${commitlintRes.errors.length > 0 ? ` — ${commitlintRes.errors[0]?.message}` : ''} |`,
    `| **Coverage Priority** | ${covRes.stats.loaded ? 'LOADED' : 'INFO'} | ${covRes.stats.loaded ? `${covRes.stats.filesWithCoverage} file(s), ${covRes.stats.untestedFindings} uncovered finding(s)` : 'No local LCOV/Istanbul coverage artifact found'} |`,
    `| **CI/CD Workflow SHA Optimizer** | ${cicdIssues === 0 ? 'PASS' : 'WARN'} | ${cicdIssues} workflow hardening finding(s) |`,
    `| **Ticket Acceptance Criteria** | ${missingAcceptanceCriteria === 0 ? 'PASS' : 'FAIL'} | ${ticketRes.totalCriteria > 0 ? `${ticketRes.satisfiedCount}/${ticketRes.totalCriteria} satisfied` : 'No ticket/RFC criteria matched in PR'} |`,
    ''
  ];

  const allActionable = [...constEval.findings, ...cicdFindings, ...ticketRes.findings];
  if (allActionable.length > 0) {
    lines.push('#### Detected Check Items');
    for (const item of allActionable.slice(0, 12)) {
      lines.push(`- **[${item.severity.toUpperCase()}]** \`${toPosixPath(item.file)}:${item.line_start}\` — ${maskSecrets(item.title)}`);
    }
    lines.push('');
  }

  return {
    markdown: lines.join('\n'),
    passed,
    constitutionViolations,
    commitlintValid: commitlintRes.valid,
    cicdIssues,
    missingAcceptanceCriteria,
    coverageLoaded: covRes.stats.loaded
  };
}

export interface SimilarHistoricalIssueMatch {
  id: string;
  title: string;
  file: string;
  severity: string;
  status: string;
  score: number;
  source: 'finding' | 'brain_memory';
}

/**
 * `/similar_issue` command executor: matches historical findings & closed PR/Brain records
 * via SQLite queries + deterministic semantic cosine similarity + keyword overlap.
 */
export function findSimilarHistoricalIssues(options: {
  db: CodePulseDatabase;
  repoId: string;
  query: string;
  limit?: number;
}): { matches: SimilarHistoricalIssueMatch[]; markdown: string } {
  const { db, repoId, query, limit = 6 } = options;
  const cleanQuery = query.trim();
  if (!cleanQuery) {
    return { matches: [], markdown: 'Provide keywords or a symbol/title after `/similar_issue` to search historical PR issues.' };
  }

  const qVec = computeDeterministicEmbedding(cleanQuery);
  const qWords = new Set(
    cleanQuery
      .toLowerCase()
      .split(/[^a-z0-9_\u0600-\u06ff]+/)
      .filter((w) => w.length >= 3)
  );

  const candidates = new Map<string, SimilarHistoricalIssueMatch>();
  const historicalFindings = db.listFindingsForRepo(repoId, 200);
  for (const f of historicalFindings) {
    const text = `${f.title} ${f.file} ${f.rule_id || ''} ${f.body}`.slice(0, 800);
    const vecScore = cosineSimilarityFloat32(qVec, computeDeterministicEmbedding(text));
    const lowerText = text.toLowerCase();
    let wordHits = 0;
    for (const w of qWords) {
      if (lowerText.includes(w)) wordHits++;
    }
    const kwScore = qWords.size > 0 ? wordHits / qWords.size : 0;
    const score = Number((vecScore * 0.55 + kwScore * 0.45).toFixed(3));
    if (score >= 0.18 || wordHits > 0) {
      candidates.set(`f:${f.id}`, {
        id: f.id,
        title: f.title,
        file: f.file,
        severity: f.severity,
        status: f.status,
        score,
        source: 'finding'
      });
    }
  }

  // Also search SQLite FTS5 / vector ProjectBrain memory entries if present
  try {
    const brainRows = db.db
      .prepare('SELECT id, title, content, kind FROM project_brain_entries WHERE repo_id = ? LIMIT 80')
      .all(repoId) as Array<{ id: string; title: string; content: string; kind: string }>;
    for (const row of brainRows) {
      const text = `${row.title} ${row.content}`.slice(0, 800);
      const vecScore = cosineSimilarityFloat32(qVec, computeDeterministicEmbedding(text));
      const lowerText = text.toLowerCase();
      let wordHits = 0;
      for (const w of qWords) {
        if (lowerText.includes(w)) wordHits++;
      }
      const kwScore = qWords.size > 0 ? wordHits / qWords.size : 0;
      const score = Number((vecScore * 0.55 + kwScore * 0.45).toFixed(3));
      if (score >= 0.2 || wordHits > 0) {
        candidates.set(`b:${row.id}`, {
          id: row.id,
          title: row.title,
          file: row.kind || 'brain',
          severity: 'info',
          status: 'archived',
          score,
          source: 'brain_memory'
        });
      }
    }
  } catch {
    // Table optional on fresh DBs without ProjectBrain writes
  }

  const matches = Array.from(candidates.values())
    .sort((a, b) => b.score - a.score)
    .slice(0, limit);

  if (matches.length === 0) {
    return {
      matches: [],
      markdown: `### Similar Historical Issues\nNo prior issues matched \`${maskSecrets(cleanQuery)}\` in this repository's history.`
    };
  }

  const lines = [
    `### Similar Historical Issues (\`${maskSecrets(cleanQuery)}\`)`,
    '',
    '| ID | Severity | Status | File | Match | Similarity |',
    '| --- | :---: | :---: | --- | --- | :---: |'
  ];
  for (const m of matches) {
    lines.push(
      `| \`${m.id}\` | \`${m.severity}\` | \`${m.status}\` | \`${toPosixPath(m.file)}\` | ${maskSecrets(m.title).slice(0, 90)} | ${Math.round(m.score * 100)}% |`
    );
  }
  lines.push('');

  return { matches, markdown: lines.join('\n') };
}

/**
 * `/update_changelog` command executor: constructs structured CHANGELOG entries from PR commits
 * and optionally updates `CHANGELOG.md` under `## [Unreleased]`.
 */
export async function generateChangelogEntryUpdate(options: {
  repoPath?: string;
  prNumber?: number;
  prTitle?: string;
  commits: string[];
  writeToDisk?: boolean;
}): Promise<{ sectionMarkdown: string; updatedContent?: string; changelogPath?: string }> {
  const security: string[] = [];
  const added: string[] = [];
  const fixed: string[] = [];
  const changed: string[] = [];

  const inputs = options.commits.length > 0 ? options.commits : options.prTitle ? [options.prTitle] : ['General PR updates'];
  const refSuffix = options.prNumber ? ` (#${options.prNumber})` : '';

  for (const rawMsg of inputs.slice(0, 25)) {
    const clean = maskSecrets(rawMsg.split(/\r?\n/)[0]?.trim() || '');
    if (!clean) continue;
    const bullet = `- ${clean}${clean.includes(`#${options.prNumber}`) ? '' : refSuffix}`;
    if (/^(?:security|sec)(?:\([^)]*\))?:/i.test(clean) || /\b(?:vuln|vulnerability|cve|ssrf|sqli|xss|rce)\b/i.test(clean)) {
      security.push(bullet);
    } else if (/^feat(?:\([^)]*\))?:/i.test(clean)) {
      added.push(bullet);
    } else if (/^fix(?:\([^)]*\))?:/i.test(clean)) {
      fixed.push(bullet);
    } else {
      changed.push(bullet);
    }
  }

  const parts: string[] = [];
  if (security.length > 0) parts.push('### Security', ...security, '');
  if (added.length > 0) parts.push('### Added', ...added, '');
  if (fixed.length > 0) parts.push('### Fixed', ...fixed, '');
  if (changed.length > 0) parts.push('### Changed', ...changed, '');
  const sectionMarkdown = parts.join('\n').trim();

  if (!options.repoPath || !options.writeToDisk) {
    return { sectionMarkdown };
  }

  const changelogAbs = safeResolveInside(path.resolve(options.repoPath), 'CHANGELOG.md');
  const existing = await fs.readFile(changelogAbs, 'utf8').catch(() => '# Changelog\n\n## [Unreleased]\n');
  let updatedContent: string;
  const unreleasedMatch = /^##\s+\[?Unreleased\]?[^\n]*$/m.exec(existing);
  if (unreleasedMatch) {
    const insertIdx = unreleasedMatch.index + unreleasedMatch[0].length;
    updatedContent = `${existing.slice(0, insertIdx)}\n\n${sectionMarkdown}\n${existing.slice(insertIdx).replace(/^\n+/, '')}`;
  } else {
    updatedContent = `# Changelog\n\n## [Unreleased]\n\n${sectionMarkdown}\n\n${existing.replace(/^#\s*Changelog\s*\n+/i, '')}`;
  }

  await fs.writeFile(changelogAbs, updatedContent, 'utf8');
  return { sectionMarkdown, updatedContent, changelogPath: changelogAbs };
}

export type { ReviewOutput };
