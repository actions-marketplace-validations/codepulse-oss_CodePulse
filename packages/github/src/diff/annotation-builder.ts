import type { Octokit } from '@octokit/rest';
import {
  maskSecrets,
  toPosixPath,
  type AttributionConfig,
  type DiffFile,
  type ReviewFinding,
  type ReviewOutput
} from '@codepulse-oss/core';
import {
  buildBlobPermalink,
  buildIdeDeepLinks,
  extractValidatedGitHubSuggestion,
  SEVERITY_ORDER,
  type ExistingOpenPrCommentRef,
  type MapPrOptions,
  type MappedPrComments,
  type PrReviewNoiseLevel,
  type PrTokenMetrics
} from './patch-parser.js';

export function buildPerFindingAiPrompt(finding: ReviewFinding): string {
  const file = toPosixPath(finding.file);
  const range =
    finding.line_end > finding.line_start
      ? `${finding.line_start}-${finding.line_end}`
      : `${finding.line_start}`;
  const callers = finding.blast_radius.direct_callers.slice(0, 4).join(', ') || 'none detected';
  const tests = finding.blast_radius.affected_tests.slice(0, 4).join(', ') || 'run existing unit/integration tests';
  return [
    `[Prompt for Claude Code / Cursor / Codex / Copilot]`,
    `Fix [${finding.severity.toUpperCase()}] ${maskSecrets(finding.title)} in ${file}:${range}${finding.rule_id ? ` (${finding.rule_id})` : ''}${finding.cwe ? ` [${finding.cwe}]` : ''}.`,
    `Root Cause: ${maskSecrets(finding.body).replace(/\s+/g, ' ').slice(0, 360)}`,
    `Required Fix: ${maskSecrets(finding.recommendation).replace(/\s+/g, ' ').slice(0, 280)}`,
    `Callers to Preserve: ${callers}`,
    `Acceptance Verification: ${tests} must pass with 0 regressions.`
  ].join('\n');
}

/**
 * Format a finding body for GitHub PR inline comment, including severity badge,
 * exact cause, IDE deep links (`codepulse://` & `vscode://`), committable suggestion,
 * and collapsible "Prompt for AI Agents" block.
 */
export function formatInlineFindingBody(
  finding: ReviewFinding,
  options: {
    diffFile?: DiffFile;
    owner?: string;
    repo?: string;
    commitSha?: string;
    repoLocalPath?: string;
  } = {}
): string {
  const parts: string[] = [];
  const deepLinks = buildIdeDeepLinks(finding.file, finding.line_start, options.repoLocalPath);
  const sevBadge =
    finding.severity === 'critical'
      ? 'CRITICAL'
      : finding.severity === 'high'
        ? 'HIGH'
        : finding.severity === 'medium'
          ? 'MEDIUM'
          : 'LOW';

  const metaBadges = [
    `Category: \`${finding.category}\``,
    finding.rule_id ? `Rule: \`${finding.rule_id}\`` : '',
    finding.cwe ? `CWE: \`${finding.cwe}\`` : '',
    `Confidence: ${Math.round(finding.confidence * 100)}%`,
    finding.reachability ? `Reachability: \`${finding.reachability}\`` : '',
    `Blast Risk: ${finding.blast_radius.risk_score}/100`,
    buildBlobPermalink(finding.file, finding.line_start, finding.line_end, options),
    `[Open in CodePulse](${deepLinks.codepulseUri})`,
    `[Open in VS Code](${deepLinks.vscodeUri})`
  ].filter(Boolean);

  parts.push(`**[${sevBadge}] ${maskSecrets(finding.title)}**`);
  parts.push(metaBadges.join(' | '));
  parts.push('');
  parts.push(`**Exact Cause:** ${maskSecrets(finding.body)}`);
  parts.push('');
  parts.push(`**Recommendation:** ${maskSecrets(finding.recommendation)}`);

  if (finding.blast_radius.direct_callers.length > 0) {
    parts.push(
      `**Direct Callers:** ${finding.blast_radius.direct_callers.slice(0, 4).map((c) => `\`${c}\``).join(', ')}`
    );
  }
  if (finding.blast_radius.affected_tests.length > 0) {
    parts.push(
      `**Impacted Tests:** ${finding.blast_radius.affected_tests.slice(0, 3).map((t) => `\`${t}\``).join(', ')}`
    );
  }

  if (finding.patch_suggestion) {
    const validated = extractValidatedGitHubSuggestion(finding.patch_suggestion, finding, options.diffFile);
    if (validated) {
      parts.push('');
      parts.push(`\`\`\`${validated.kind}`);
      parts.push(validated.content);
      parts.push('```');
    }
  }

  parts.push('');
  parts.push('<details><summary>Prompt for AI Agents (Claude Code / Cursor / Codex / Copilot)</summary>');
  parts.push('');
  parts.push('```text');
  parts.push(buildPerFindingAiPrompt(finding));
  parts.push('```');
  parts.push('</details>');
  parts.push('');
  parts.push(`<sub>CodePulse Finding ID: \`${finding.id}\`</sub>`);
  return parts.join('\n');
}

export function sanitizeMermaidLabel(text: string): string {
  return text.replace(/["[\]{}()<>|`#;]/g, '').replace(/\s+/g, ' ').trim();
}

function classifyDiffChapter(relPath: string): { key: string; label: string; isMechanical: boolean } {
  const lower = relPath.toLowerCase();
  const base = lower.split('/').pop() || lower;
  if (
    lower.endsWith('package-lock.json') ||
    lower.endsWith('yarn.lock') ||
    lower.endsWith('pnpm-lock.yaml') ||
    lower.endsWith('.d.ts') ||
    lower.endsWith('.snap') ||
    lower.includes('/__snapshots__/') ||
    lower.includes('.min.')
  ) {
    return { key: 'mechanical', label: 'Mechanical / Lockfiles / Generated', isMechanical: true };
  }
  if (/(?:auth|session|jwt|oauth|rbac|policy|security|crypto|secret|middleware|guard)/.test(lower)) {
    return { key: 'security', label: 'Chapter 1: Security, Auth & Access Control', isMechanical: false };
  }
  if (/(?:migration|schema|sql|prisma|drizzle|db\/|database|store)/.test(lower)) {
    return { key: 'database', label: 'Chapter 2: Database, Migrations & Persistence', isMechanical: false };
  }
  if (/(?:route|controller|handler|api|graphql|openapi|service|server)/.test(lower)) {
    return { key: 'api', label: 'Chapter 3: API Handlers, Contracts & Core Services', isMechanical: false };
  }
  if (/(?:\.tsx?$|\.jsx?$|ui\/|components\/|pages\/|styles\.css)/.test(lower) && !/(?:test|spec)\./.test(lower)) {
    return { key: 'ui_app', label: 'Chapter 4: Application & UI Modules', isMechanical: false };
  }
  if (/(?:test|spec)\./.test(lower) || lower.includes('/__tests__/')) {
    return { key: 'tests', label: 'Chapter 5: Tests & Verification Suites', isMechanical: false };
  }
  if (/^(?:\.github\/|dockerfile|package\.json|tsconfig|eslint|prettier|action\.yml)/.test(lower) || base.endsWith('.yml') || base.endsWith('.yaml')) {
    return { key: 'infra', label: 'Chapter 6: CI/CD, Config & Tooling', isMechanical: false };
  }
  return { key: 'other', label: 'Chapter 7: Documentation & Supporting Files', isMechanical: false };
}

export function buildPrSequenceDiagramMermaid(diffFiles: DiffFile[], findings: ReviewFinding[]): string[] {
  const modules = Array.from(
    new Set(
      diffFiles.map((df) => {
        const rel = toPosixPath(df.newPath);
        const segs = rel.split('/');
        return segs.length > 1 ? segs.slice(0, Math.min(2, segs.length - 1)).join('/') : rel;
      })
    )
  ).slice(0, 6);

  if (modules.length < 2) return [];

  const alias = (idx: number) => `M${idx}`;
  const lines: string[] = ['```mermaid', 'sequenceDiagram'];
  modules.forEach((mod, idx) => {
    lines.push(`  participant ${alias(idx)} as ${sanitizeMermaidLabel(mod)}`);
  });

  let edgesAdded = 0;
  for (let i = 0; i < modules.length - 1; i++) {
    const src = alias(i);
    const dst = alias(i + 1);
    const matchingFinding = findings.find((f) => toPosixPath(f.file).startsWith(modules[i + 1]!) && (f.severity === 'critical' || f.severity === 'high'));
    const label = matchingFinding
      ? sanitizeMermaidLabel(`Review flag: ${matchingFinding.rule_id || matchingFinding.category}`)
      : 'PR data/control flow';
    lines.push(`  ${src}->>+${dst}: ${label}`);
    lines.push(`  ${dst}-->>-${src}: Validated response`);
    edgesAdded++;
    if (edgesAdded >= 5) break;
  }

  lines.push('```', '');
  return lines;
}

export function buildLabeledPrWalkthroughMermaid(
  diffFiles: DiffFile[],
  findings: ReviewFinding[],
  options: { includeSequenceDiagram?: boolean } = {}
): string[] {
  const capped = diffFiles.slice(0, 8);
  if (capped.length === 0) return [];

  const lines: string[] = ['```mermaid', 'flowchart LR'];
  const nodeIdByPath = new Map<string, string>();
  const byDomain = new Map<string, Array<{ id: string; decl: string }>>();

  capped.forEach((df, idx) => {
    const rel = toPosixPath(df.newPath);
    const id = `N${idx}`;
    nodeIdByPath.set(rel, id);
    const parts = rel.split('/');
    const baseName = parts[parts.length - 1] || `file_${idx}`;
    const dirDomain = parts.length > 1 ? parts.slice(0, Math.min(2, parts.length - 1)).join('/') : 'root';
    const fileFindingCount = findings.filter((f) => toPosixPath(f.file) === rel).length;
    const added = df.hunks.reduce((s, h) => s + h.addedLines.length, 0);
    const deleted = df.hunks.reduce((s, h) => s + h.deletedLines.length, 0);
    const countSuffix = fileFindingCount > 0 ? ` · ${fileFindingCount} issue${fileFindingCount === 1 ? '' : 's'}` : '';
    const safeLabel = sanitizeMermaidLabel(`${baseName} +${added}/-${deleted}${countSuffix}`);
    const list = byDomain.get(dirDomain) ?? [];
    list.push({ id, decl: `${id}["${safeLabel}"]` });
    byDomain.set(dirDomain, list);
  });

  let sgIdx = 0;
  for (const [domain, items] of byDomain.entries()) {
    const safeDom = sanitizeMermaidLabel(domain) || `module_${sgIdx}`;
    lines.push(`  subgraph SG${sgIdx++}["${safeDom}"]`);
    for (const item of items) {
      lines.push(`    ${item.decl}`);
    }
    lines.push('  end');
  }

  const edgeSet = new Set<string>();
  for (const f of findings) {
    const targetNode = nodeIdByPath.get(toPosixPath(f.file));
    if (!targetNode) continue;
    for (const caller of f.blast_radius?.direct_callers ?? []) {
      const callerFile = toPosixPath(caller.split(':')[0] || '');
      const callerNode = nodeIdByPath.get(callerFile);
      if (callerNode && callerNode !== targetNode) {
        edgeSet.add(`  ${callerNode} --> ${targetNode}`);
      }
    }
  }
  for (const edge of Array.from(edgeSet).slice(0, 12)) {
    lines.push(edge);
  }

  lines.push('```', '');

  if (options.includeSequenceDiagram !== false) {
    const seqLines = buildPrSequenceDiagramMermaid(diffFiles, findings);
    if (seqLines.length > 0) {
      lines.push(...seqLines);
    }
  }

  return lines;
}

export function buildStructuredWalkthroughMarkdown(
  diffFiles: DiffFile[],
  findings: ReviewFinding[],
  forceStructured = false
): { lines: string[]; usedStructuredWalkthrough: boolean } {
  if (diffFiles.length === 0) {
    return { lines: [], usedStructuredWalkthrough: false };
  }

  const isLargePr = forceStructured || diffFiles.length >= 30;
  if (!isLargePr) {
    const lines = [`<details><summary>Files Walkthrough (${diffFiles.length} file(s))</summary>`, ''];
    lines.push('| File | Changes | Blast Findings |');
    lines.push('| --- | --- | --- |');
    for (const df of diffFiles.slice(0, 40)) {
      const p = toPosixPath(df.newPath);
      const added = df.hunks.reduce((s, h) => s + h.addedLines.length, 0);
      const deleted = df.hunks.reduce((s, h) => s + h.deletedLines.length, 0);
      const count = findings.filter((f) => toPosixPath(f.file) === p).length;
      lines.push(`| \`${p}\` | +${added} / -${deleted} | ${count} |`);
    }
    lines.push('', '</details>', '');
    return { lines, usedStructuredWalkthrough: false };
  }

  const chapters = new Map<string, { label: string; isMechanical: boolean; files: Array<{ path: string; added: number; deleted: number; findingCount: number }> }>();
  for (const df of diffFiles) {
    const p = toPosixPath(df.newPath);
    const chap = classifyDiffChapter(p);
    const added = df.hunks.reduce((s, h) => s + h.addedLines.length, 0);
    const deleted = df.hunks.reduce((s, h) => s + h.deletedLines.length, 0);
    const findingCount = findings.filter((f) => toPosixPath(f.file) === p).length;
    const bucket = chapters.get(chap.key) ?? { label: chap.label, isMechanical: chap.isMechanical, files: [] };
    bucket.files.push({ path: p, added, deleted, findingCount });
    chapters.set(chap.key, bucket);
  }

  const lines: string[] = [
    `### Structured PR Walkthrough (${diffFiles.length} files · Chapterized Review)`,
    ''
  ];

  const primaryChapters = Array.from(chapters.values()).filter((c) => !c.isMechanical);
  const mechanicalChapters = Array.from(chapters.values()).filter((c) => c.isMechanical);

  for (const ch of primaryChapters) {
    lines.push(`<details open><summary>${ch.label} (${ch.files.length} file(s))</summary>`, '');
    lines.push('| File | Changes | Findings |');
    lines.push('| --- | --- | :---: |');
    for (const f of ch.files.slice(0, 30)) {
      lines.push(`| \`${f.path}\` | +${f.added} / -${f.deleted} | ${f.findingCount} |`);
    }
    if (ch.files.length > 30) {
      lines.push(`| _...${ch.files.length - 30} additional file(s) in chapter_ | — | — |`);
    }
    lines.push('', '</details>', '');
  }

  if (mechanicalChapters.length > 0) {
    const mechFiles = mechanicalChapters.flatMap((m) => m.files);
    lines.push(`<details><summary>Mechanical / Lockfile / Generated Changes (${mechFiles.length} file(s) collapsed)</summary>`, '');
    for (const f of mechFiles.slice(0, 25)) {
      lines.push(`- \`${f.path}\` (+${f.added} / -${f.deleted})`);
    }
    lines.push('', '</details>', '');
  }

  const topRiskFiles = diffFiles
    .slice(0, 3)
    .map((d) => `\`${toPosixPath(d.newPath)}\``)
    .join(', ');
  const authOrDbPresent = primaryChapters.some((c) => c.label.includes('Security') || c.label.includes('Database'));
  const contractOrUiPresent = primaryChapters.some((c) => c.label.includes('API') || c.label.includes('UI'));

  lines.push('#### 3 Business-Intent Verification Questions');
  lines.push(
    `1. **Scope & Boundary Intent:** Do changes across ${topRiskFiles} preserve backward compatibility for existing callers and external clients?`,
    authOrDbPresent
      ? `2. **Auth & Data Safety:** Have authorization checks, tenant isolation / RLS policies, and migration rollback paths been explicitly verified for modified security/database files?`
      : `2. **Failure & Edge-Case Handling:** Are all new branches and error paths covered with explicit validation and timeout guards?`,
    contractOrUiPresent
      ? `3. **Product & Contract Alignment:** Do API responses, pricing/quota rules, and client UI state match documented requirements and user-facing policies?`
      : `3. **Operational Readiness:** Are build configs, secrets handling, and CI workflows intentionally updated without unintended environment side effects?`
  );
  lines.push('');

  return { lines, usedStructuredWalkthrough: true };
}

export function buildHotspotMatrixMarkdown(findings: ReviewFinding[]): string[] {
  if (findings.length === 0) return [];
  const byCat = new Map<
    string,
    { critical: number; high: number; medium: number; low: number; files: Set<string> }
  >();
  for (const f of findings) {
    const cat = f.category || 'general';
    const row = byCat.get(cat) ?? { critical: 0, high: 0, medium: 0, low: 0, files: new Set<string>() };
    if (f.severity === 'critical') row.critical++;
    else if (f.severity === 'high') row.high++;
    else if (f.severity === 'medium') row.medium++;
    else row.low++;
    row.files.add(toPosixPath(f.file));
    byCat.set(cat, row);
  }
  const lines = [
    '| Domain | Critical | High | Medium | Low | Files |',
    '| --- | :---: | :---: | :---: | :---: | :---: |'
  ];
  const sorted = Array.from(byCat.entries()).sort(
    (a, b) =>
      b[1].critical * 100 + b[1].high * 20 + b[1].medium * 4 - (a[1].critical * 100 + a[1].high * 20 + a[1].medium * 4)
  );
  for (const [cat, r] of sorted) {
    lines.push(`| \`${cat}\` | ${r.critical} | ${r.high} | ${r.medium} | ${r.low} | ${r.files.size} |`);
  }
  lines.push('');
  return lines;
}

export function buildMasterFixPrompt(findings: ReviewFinding[]): string {
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
  );
  const items = sorted.slice(0, 60).map((f, idx) => {
    const range = f.line_end > f.line_start ? `${f.line_start}-${f.line_end}` : `${f.line_start}`;
    const callers = f.blast_radius.direct_callers.slice(0, 2).join(', ') || 'none';
    return `${idx + 1}. [${f.severity.toUpperCase()}] ${toPosixPath(f.file)}:${range}${f.cwe ? ` (${f.cwe})` : f.rule_id ? ` (${f.rule_id})` : ''} — ${maskSecrets(f.title)}. Fix: ${maskSecrets(f.recommendation).replace(/\s+/g, ' ').slice(0, 180)} (Callers: ${callers})`;
  });
  return [
    `Fix all ${findings.length} open CodePulse PR finding(s) below without breaking downstream callers:`,
    '',
    ...items,
    ...(findings.length > 60 ? [`...plus ${findings.length - 60} additional low-priority item(s) in the PR ledger.`] : []),
    '',
    'Verification Protocol:',
    '1. Preserve function signatures and AST callers listed above.',
    '2. Run unit tests & typecheck cleanly.',
    '3. Call CodePulse MCP `revalidate_findings` (or re-run incremental PR delta scan) to confirm 0 remaining blockers.'
  ].join('\n');
}

export function formatLedgerFindingEntry(
  f: ReviewFinding,
  opts: { owner?: string; repo?: string; commitSha?: string; repoLocalPath?: string }
): string {
  const link = buildBlobPermalink(f.file, f.line_start, f.line_end, opts);
  const deepLinks = buildIdeDeepLinks(f.file, f.line_start, opts.repoLocalPath);
  const ruleBadge = f.rule_id ? ` · \`${f.rule_id}\`` : '';
  const cweBadge = f.cwe ? ` · \`${f.cwe}\`` : '';
  const callers = f.blast_radius.direct_callers.slice(0, 3);
  const entry: string[] = [
    `- **[${f.severity.toUpperCase()}]** ${link}${ruleBadge}${cweBadge} · [CodePulse](${deepLinks.codepulseUri}) — **${maskSecrets(f.title)}** (\`${f.id}\`)`,
    `  - **Exact Cause:** ${maskSecrets(f.body).replace(/\r?\n/g, ' ').slice(0, 420)}`,
    `  - **Fix:** ${maskSecrets(f.recommendation).replace(/\r?\n/g, ' ').slice(0, 320)}`
  ];
  if (callers.length > 0) {
    entry.push(`  - **Blast Radius Callers:** ${callers.map((c) => `\`${c}\``).join(', ')}`);
  }
  if (f.evidence) {
    const snippet = maskSecrets(f.evidence).trim().slice(0, 260);
    if (snippet) {
      entry.push(`  - **Evidence:** \`${snippet.replace(/`/g, "'").replace(/\r?\n/g, ' ')}\``);
    }
  }
  entry.push(
    `  - <details><summary>Prompt for AI Agents</summary>\n\n\`\`\`text\n${buildPerFindingAiPrompt(f)}\n\`\`\`\n</details>`
  );
  return entry.join('\n');
}

export async function publishPrReviewViaBroker(options: {
  brokerUrl: string;
  userToken: string;
  owner: string;
  repo: string;
  prNumber: number;
  commitSha: string;
  mapped: MappedPrComments;
  output: ReviewOutput;
  commentPolicy?: 'fresh_per_commit' | 'update_summary';
  fetchImpl?: typeof fetch;
}): Promise<{ postedInline: number; summaryCommentId: number; postedAs?: string }> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  let baseUrl = options.brokerUrl;
  while (baseUrl.endsWith('/')) baseUrl = baseUrl.slice(0, -1);
  const endpoint = `${baseUrl}/v1/pr-bot`;
  const annotations = options.output.findings.slice(0, 50).map((f) => ({
    path: toPosixPath(f.file),
    start_line: Math.max(1, f.line_start),
    end_line: Math.max(1, f.line_end || f.line_start),
    annotation_level:
      f.severity === 'critical' || f.severity === 'high'
        ? ('failure' as const)
        : f.severity === 'medium'
          ? ('warning' as const)
          : ('notice' as const),
    title: maskSecrets(f.title).slice(0, 120),
    message: maskSecrets(`${f.body}\nRecommendation: ${f.recommendation}`).slice(0, 1000)
  }));

  const res = await fetchFn(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${options.userToken}`
    },
    body: JSON.stringify({
      action: 'publish_review',
      owner: options.owner,
      repo: options.repo,
      prNumber: options.prNumber,
      commitSha: options.commitSha,
      commentPolicy: options.commentPolicy ?? 'update_summary',
      mergeGatePassed: options.output.merge_gate.passed,
      summaryBody: options.mapped.summaryBody,
      continuationBodies: options.mapped.continuationBodies,
      inlineComments: options.mapped.inlineComments.map((c) => ({
        path: c.path,
        line: c.line,
        ...(c.start_line ? { start_line: c.start_line } : {}),
        side: c.side,
        body: c.body
      })),
      checkRun: {
        name: 'CodePulse Review Gate',
        conclusion: options.output.merge_gate.passed ? 'success' : 'action_required',
        title: options.output.merge_gate.reason,
        summary: options.mapped.summaryBody.slice(0, 65_000),
        annotations
      }
    }),
    signal: AbortSignal.timeout(30_000)
  });

  const body = (await res.json().catch(() => ({}))) as {
    ok?: boolean;
    postedInline?: number;
    summaryCommentId?: number;
    postedAs?: string;
    installUrl?: string;
    error?: string;
  };
  if (!res.ok || !body.ok) {
    const installHint = body.installUrl ? ` Install App: ${body.installUrl}` : '';
    const err = new Error(`${body.error || `Bot Broker HTTP ${res.status}`}${installHint}`);
    (err as Error & { status?: number }).status = res.status;
    throw err;
  }
  return {
    postedInline: body.postedInline ?? 0,
    summaryCommentId: body.summaryCommentId ?? 0,
    postedAs: body.postedAs
  };
}

export async function publishPrReviewWithMapper(
  options: {
    octokit: Octokit;
    owner: string;
    repo: string;
    prNumber: number;
    commitSha: string;
    output: ReviewOutput;
    prDiffText: string;
    commentPolicy?: 'fresh_per_commit' | 'update_summary';
    attribution?: Partial<AttributionConfig>;
    tokenMetrics?: PrTokenMetrics;
    maxInlineComments?: number;
    reviewNoise?: PrReviewNoiseLevel;
    demotedRuleIds?: string[];
    isIncrementalDelta?: boolean;
    incrementalCommits?: string[];
    stackedParentPrNumber?: number;
    authMode?: string;
    userToken?: string;
    botBrokerUrl?: string;
    airGapMode?: boolean;
    fetchImpl?: typeof fetch;
  },
  mapFn: (output: ReviewOutput, diff: string, opts: MapPrOptions) => MappedPrComments
): Promise<{ postedInline: number; summaryCommentId: number; continuationCommentIds?: number[]; postedAs?: string }> {
  const {
    octokit,
    owner,
    repo,
    prNumber,
    commitSha,
    output,
    prDiffText,
    commentPolicy = 'update_summary',
    attribution,
    tokenMetrics,
    maxInlineComments
  } = options;

  let existingOpenComments: ExistingOpenPrCommentRef[] = [];
  try {
    const listReviewCommentsFn = (octokit.pulls as unknown as { listReviewComments?: typeof octokit.pulls.listReviewComments })
      ?.listReviewComments;
    if (typeof listReviewCommentsFn === 'function') {
      const revRes = await listReviewCommentsFn.call(octokit.pulls, {
        owner,
        repo,
        pull_number: prNumber,
        per_page: 100
      });
      existingOpenComments = (revRes.data ?? []).map((c) => ({
        path: c.path,
        line: c.line ?? c.original_line ?? 0,
        body: c.body ?? ''
      }));
    }
  } catch {
    existingOpenComments = [];
  }

  const mapped = mapFn(output, prDiffText, {
    attribution,
    tokenMetrics,
    maxInlineComments,
    existingOpenComments,
    owner,
    repo,
    commitSha,
    reviewNoise: options.reviewNoise,
    demotedRuleIds: options.demotedRuleIds,
    isIncrementalDelta: options.isIncrementalDelta,
    incrementalCommits: options.incrementalCommits,
    stackedParentPrNumber: options.stackedParentPrNumber
  });

  const airGapActive = options.airGapMode ?? process.env.CODEPULSE_AIR_GAP === 'true';
  const brokerUrl = (options.botBrokerUrl ?? process.env.CODEPULSE_BOT_BROKER_URL ?? '').trim();
  const callerToken = (options.userToken ?? process.env.GITHUB_TOKEN ?? '').trim();
  if (options.authMode !== 'github_app' && !airGapActive && brokerUrl && callerToken) {
    try {
      return await publishPrReviewViaBroker({
        brokerUrl,
        userToken: callerToken,
        owner,
        repo,
        prNumber,
        commitSha,
        mapped,
        output,
        commentPolicy,
        fetchImpl: options.fetchImpl
      });
    } catch (brokerErr) {
      const status = (brokerErr as { status?: number })?.status;
      if (status === 403 || status === 428) {
        throw brokerErr;
      }
    }
  }

  let summaryCommentId = 0;
  let existingIssueComments: Array<{ id: number; body?: string | null }> = [];
  if (commentPolicy === 'update_summary') {
    const { data: comments } = await octokit.issues.listComments({
      owner,
      repo,
      issue_number: prNumber,
      per_page: 100
    });
    existingIssueComments = comments;
    const existing = comments.find((c) => c.body?.includes('<!-- codepulse-summary -->'));
    if (existing) {
      const updated = await octokit.issues.updateComment({
        owner,
        repo,
        comment_id: existing.id,
        body: mapped.summaryBody
      });
      summaryCommentId = updated.data.id;
    }
  }

  if (!summaryCommentId) {
    const created = await octokit.issues.createComment({
      owner,
      repo,
      issue_number: prNumber,
      body: mapped.summaryBody
    });
    summaryCommentId = created.data.id;
  }

  const continuationCommentIds: number[] = [];
  for (let idx = 0; idx < mapped.continuationBodies.length; idx++) {
    const contBody = mapped.continuationBodies[idx]!;
    const marker = `<!-- codepulse-ledger-part-${idx + 2} -->`;
    const existingPart =
      commentPolicy === 'update_summary'
        ? existingIssueComments.find((c) => c.body?.includes(marker))
        : undefined;
    if (existingPart) {
      const upd = await octokit.issues.updateComment({
        owner,
        repo,
        comment_id: existingPart.id,
        body: contBody
      });
      continuationCommentIds.push(upd.data.id);
    } else {
      const crt = await octokit.issues.createComment({
        owner,
        repo,
        issue_number: prNumber,
        body: contBody
      });
      continuationCommentIds.push(crt.data.id);
    }
  }
  if (commentPolicy === 'update_summary' && existingIssueComments.length > 0) {
    for (const stale of existingIssueComments) {
      const m = /<!-- codepulse-ledger-part-(\d+) -->/.exec(stale.body || '');
      if (!m?.[1]) continue;
      const stalePartNum = Number(m[1]);
      if (stalePartNum > mapped.continuationBodies.length + 1) {
        await octokit.issues
          .updateComment({
            owner,
            repo,
            comment_id: stale.id,
            body: `<!-- codepulse-ledger-part-${stalePartNum} -->\n<sub>Resolved / superseded by latest CodePulse commit summary above.</sub>`
          })
          .catch(() => undefined);
      }
    }
  }

  let postedInline = 0;
  if (mapped.inlineComments.length > 0) {
    const desiredEvent = output.merge_gate.passed ? 'COMMENT' : 'REQUEST_CHANGES';
    const rawComments = mapped.inlineComments.map((c) => ({
      path: c.path,
      line: c.line,
      ...(c.start_line ? { start_line: c.start_line } : {}),
      side: c.side,
      body: c.body
    }));
    const reviewPayload = {
      owner,
      repo,
      pull_number: prNumber,
      commit_id: commitSha,
      body: `CodePulse posted top ${mapped.inlineComments.length} high-signal inline issue(s) on commit \`${commitSha.slice(0, 7)}\`${mapped.summaryFindings.length > 0 ? ` (${mapped.summaryFindings.length} additional finding(s) organized in the Summary Ledger)` : ''}.`,
      comments: rawComments
    };
    let batchPosted = false;
    try {
      await octokit.pulls.createReview({ ...reviewPayload, event: desiredEvent });
      batchPosted = true;
      postedInline = rawComments.length;
    } catch {
      try {
        await octokit.pulls.createReview({ ...reviewPayload, event: 'COMMENT' });
        batchPosted = true;
        postedInline = rawComments.length;
      } catch {
        const singleLineComments = rawComments.map((c) => ({
          path: c.path,
          line: c.line,
          side: c.side,
          body: c.body
        }));
        try {
          await octokit.pulls.createReview({ ...reviewPayload, comments: singleLineComments, event: 'COMMENT' });
          batchPosted = true;
          postedInline = singleLineComments.length;
        } catch {
          batchPosted = false;
        }
      }
    }
    if (!batchPosted && typeof octokit.pulls?.createReviewComment === 'function') {
      for (const c of rawComments) {
        try {
          await octokit.pulls.createReviewComment({
            owner,
            repo,
            pull_number: prNumber,
            commit_id: commitSha,
            path: c.path,
            line: c.line,
            side: c.side,
            body: c.body
          });
          postedInline++;
        } catch {
          // Skip only invalid coordinates
        }
      }
    }
  }

  try {
    const annotations = output.findings.slice(0, 50).map((f) => ({
      path: toPosixPath(f.file),
      start_line: Math.max(1, f.line_start),
      end_line: Math.max(1, f.line_end || f.line_start),
      annotation_level:
        f.severity === 'critical' || f.severity === 'high'
          ? ('failure' as const)
          : f.severity === 'medium'
            ? ('warning' as const)
            : ('notice' as const),
      title: maskSecrets(f.title).slice(0, 120),
      message: maskSecrets(`${f.body}\nRecommendation: ${f.recommendation}`).slice(0, 1000)
    }));

    await octokit.checks.create({
      owner,
      repo,
      name: 'CodePulse Review Gate',
      head_sha: commitSha,
      status: 'completed',
      conclusion: output.merge_gate.passed ? 'success' : 'action_required',
      output: {
        title: output.merge_gate.reason,
        summary: mapped.summaryBody.slice(0, 65_000),
        annotations
      }
    });
  } catch {
    try {
      await octokit.repos.createCommitStatus({
        owner,
        repo,
        sha: commitSha,
        state: output.merge_gate.passed ? 'success' : 'failure',
        context: 'CodePulse Review Gate',
        description: maskSecrets(output.merge_gate.reason).slice(0, 140),
        target_url: 'https://github.com/codepulse-oss/CodePulse'
      });
    } catch {
      // Token lacks both checks:write and repo:status
    }
  }

  return { postedInline, summaryCommentId, continuationCommentIds };
}
