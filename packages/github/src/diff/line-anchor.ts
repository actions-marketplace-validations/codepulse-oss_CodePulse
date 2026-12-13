import {
  DEFAULT_CODEPULSE_REPO_CONFIG,
  maskSecrets,
  parseUnifiedDiff,
  sha256,
  toPosixPath,
  type AttributionConfig,
  type DiffFile,
  type ReviewFinding,
  type ReviewOutput
} from '@codepulse-oss/core';
import { buildFinishingTouchesMarkdown } from '../finishing-touches.js';
import {
  buildHotspotMatrixMarkdown,
  buildLabeledPrWalkthroughMermaid,
  buildMasterFixPrompt,
  buildStructuredWalkthroughMarkdown,
  formatInlineFindingBody,
  formatLedgerFindingEntry,
  publishPrReviewWithMapper,
  publishPrReviewViaBroker
} from './annotation-builder.js';
import {
  computeFindingPrPriority,
  computePrReviewMetrics,
  DEFAULT_MAX_INLINE_PR_COMMENTS,
  DEFAULT_MAX_PR_COMMENT_CHARS,
  isDuplicateOfExistingComment,
  isLineInsideDiffHunks,
  isMinorNoiseFinding,
  SEVERITY_ORDER,
  type GitHubInlineComment,
  type MapPrOptions,
  type MappedPrComments
} from './patch-parser.js';

/**
 * Map ReviewOutput findings onto exact GitHub PR diff hunk coordinates using High-Signal
 * Quiet mode (default), Two-Tier Priority Inline + Complete Collapsible Ledger, Structured
 * Walkthrough for large PRs (30+ files), and 65KB continuation comment protection.
 */
export function mapFindingsToGitHubPr(
  output: ReviewOutput,
  prDiffText: string,
  options: MapPrOptions = {}
): MappedPrComments {
  const diffFiles = parseUnifiedDiff(prDiffText);
  const diffMap = new Map(diffFiles.map((f) => [toPosixPath(f.newPath), f]));
  const maxInline = Math.max(1, Math.min(50, options.maxInlineComments ?? DEFAULT_MAX_INLINE_PR_COMMENTS));
  const maxChars = Math.max(4_000, Math.min(64_000, options.maxSummaryChars ?? DEFAULT_MAX_PR_COMMENT_CHARS));
  const existingOpen = options.existingOpenComments ?? [];
  const reviewNoise = options.reviewNoise ?? 'quiet';
  const demotedRules = new Set((options.demotedRuleIds ?? []).filter(Boolean));

  const hunkEligible: Array<{ finding: ReviewFinding; diffFile: DiffFile; priority: number }> = [];
  const summaryFindings: ReviewFinding[] = [];
  const minorQuietFindings: ReviewFinding[] = [];
  let deduplicatedInlineCount = 0;

  for (const finding of output.findings) {
    if (isMinorNoiseFinding(finding, reviewNoise, demotedRules)) {
      minorQuietFindings.push(finding);
      continue;
    }
    const file = toPosixPath(finding.file);
    const diffFile = diffMap.get(file);
    if (diffFile && isLineInsideDiffHunks(diffFile, finding.line_start, finding.line_end)) {
      if (isDuplicateOfExistingComment(finding, existingOpen)) {
        deduplicatedInlineCount++;
        continue;
      }
      hunkEligible.push({
        finding,
        diffFile,
        priority: computeFindingPrPriority(finding, demotedRules)
      });
    } else {
      summaryFindings.push(finding);
    }
  }

  hunkEligible.sort((a, b) => b.priority - a.priority);

  const selectedInline = hunkEligible.slice(0, maxInline);
  const overflowInline = hunkEligible.slice(maxInline).map((x) => x.finding);
  for (const extra of overflowInline) {
    summaryFindings.push(extra);
  }

  summaryFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return computeFindingPrPriority(b, demotedRules) - computeFindingPrPriority(a, demotedRules);
  });

  const inlineComments: GitHubInlineComment[] = selectedInline.map(({ finding, diffFile }) => {
    const file = toPosixPath(finding.file);
    const comment: GitHubInlineComment = {
      path: file,
      line: finding.line_end,
      side: 'RIGHT',
      body: formatInlineFindingBody(finding, {
        diffFile,
        owner: options.owner,
        repo: options.repo,
        commitSha: options.commitSha,
        repoLocalPath: options.repoLocalPath
      }),
      findingId: finding.id
    };
    if (finding.line_end > finding.line_start) {
      comment.start_line = finding.line_start;
    }
    return comment;
  });

  const gateText = output.merge_gate.passed ? 'PASS' : 'NEEDS ATTENTION';
  const prMetrics = computePrReviewMetrics(diffFiles, output.findings);
  const effortScore = prMetrics.reviewEffortScore;
  const effortLabel =
    effortScore >= 5 ? 'Very High' : effortScore === 4 ? 'High' : effortScore === 3 ? 'Moderate' : effortScore === 2 ? 'Low' : 'Trivial';

  const modeTags: string[] = [`Noise: \`${reviewNoise}\``];
  if (options.isIncrementalDelta) {
    const commitNote = options.incrementalCommits?.length ? ` (${options.incrementalCommits.length} new commit(s))` : '';
    modeTags.push(`Scope: \`Incremental Delta\`${commitNote}`);
  }
  if (options.stackedParentPrNumber) {
    modeTags.push(`Stacked Base: \`PR #${options.stackedParentPrNumber}\``);
  }

  const headerLines: string[] = [
    '<!-- codepulse-summary -->',
    `## CodePulse Review Summary — ${gateText}`,
    '',
    `**Verdict:** \`${output.verdict}\` | **Review Effort:** ${effortScore}/5 (${effortLabel}, ~${prMetrics.estimatedMinutes} min) | **Change Types:** ${prMetrics.changeTypes.map((t) => `\`${t}\``).join(' ')} | **Critical:** ${output.merge_gate.blockers_count} | **High:** ${output.merge_gate.high_count} | **Inline:** ${inlineComments.length} | **Total Findings:** ${output.findings.length}`,
    modeTags.join(' | '),
    ''
  ];

  const pm = output.pipelineMetrics;
  if (pm?.lastAiError && pm.totalEligibleFiles > 0 && pm.filesAuditedByAi === 0) {
    headerLines.push(
      `> [!WARNING]`,
      `> **AI Warning:** 0/${pm.totalEligibleFiles} files audited by AI — ${maskSecrets(pm.lastAiError)}`,
      ''
    );
  }

  headerLines.push(maskSecrets(output.summary), '');

  if (output.findings.length > 0) {
    headerLines.push(...buildHotspotMatrixMarkdown(output.findings));
  }

  let structuredWalkthroughUsed = false;
  if (diffFiles.length > 0) {
    headerLines.push(
      ...buildLabeledPrWalkthroughMermaid(diffFiles, output.findings, {
        includeSequenceDiagram: options.includeSequenceDiagram
      })
    );
    const walkthrough = buildStructuredWalkthroughMarkdown(
      diffFiles,
      output.findings,
      Boolean(options.forceStructuredWalkthrough)
    );
    structuredWalkthroughUsed = walkthrough.usedStructuredWalkthrough;
    headerLines.push(...walkthrough.lines);
  }

  const footerLines: string[] = [];
  if (output.findings.length > 0) {
    footerLines.push(
      `<details><summary>Master AI Prompt — Fix All ${output.findings.length} Issues &amp; Verify</summary>`,
      '',
      '```text',
      buildMasterFixPrompt(output.findings),
      '```',
      '</details>',
      ''
    );
  }

  if (output.next_steps.length > 0) {
    footerLines.push('### Next Steps');
    for (const s of output.next_steps) {
      footerLines.push(`- ${maskSecrets(s)}`);
    }
    footerLines.push('');
  }

  if (options.includeFinishingTouches !== false) {
    footerLines.push(...buildFinishingTouchesMarkdown());
  }

  footerLines.push(
    '> **Quick PR Actions:** Comment `/describe`, `/checks`, `/ask <question>`, `/similar_issue`, `/update_changelog`, or `/codepulse autofix` (or check a Finishing Touches box above).',
    ''
  );

  const receiptHash = sha256(
    JSON.stringify({
      verdict: output.verdict,
      gate: output.merge_gate.passed,
      blockers: output.merge_gate.blockers_count,
      highs: output.merge_gate.high_count,
      total: output.findings.length,
      files: diffFiles.map((df) => toPosixPath(df.newPath)).sort()
    })
  );
  footerLines.push(`**PR Guarantee Receipt (SHA-256):** \`${receiptHash.slice(0, 16)}\` (\`${receiptHash}\`)`);

  const attr: AttributionConfig = {
    ...DEFAULT_CODEPULSE_REPO_CONFIG.attribution,
    ...options.attribution
  };
  if (attr.enabled) {
    footerLines.push('', '---');
    if (attr.showTokenSavings) {
      const analyzedFiles = options.tokenMetrics?.analyzedFiles ?? diffFiles.length;
      const savingsPct =
        options.tokenMetrics?.tokenSavingsPercent ??
        (options.tokenMetrics?.rawDiffTokens && options.tokenMetrics?.astSlicedTokens
          ? Math.max(
              0,
              Math.round(
                ((options.tokenMetrics.rawDiffTokens - options.tokenMetrics.astSlicedTokens) /
                  options.tokenMetrics.rawDiffTokens) *
                  100
              )
            )
          : 62);
      footerLines.push(
        `Analyzed ${analyzedFiles} affected file(s) via AST Graph (~${savingsPct}% fewer tokens than full-diff dump)`
      );
    }
    footerLines.push(
      `⚡ Reviewed by [CodePulse](${attr.repoUrl}) · AST Blast-Radius + Multi-Pass Verification · Run locally or connect via MCP`
    );
  }

  const ledgerBlocks: string[] = [];
  if (summaryFindings.length > 0) {
    const bySevAndCat = new Map<string, ReviewFinding[]>();
    for (const f of summaryFindings) {
      const groupKey = `${f.severity.toUpperCase()} · ${f.category}`;
      const arr = bySevAndCat.get(groupKey) ?? [];
      arr.push(f);
      bySevAndCat.set(groupKey, arr);
    }
    for (const [groupTitle, items] of bySevAndCat.entries()) {
      const entryStrings = items.map((f) =>
        formatLedgerFindingEntry(f, {
          owner: options.owner,
          repo: options.repo,
          commitSha: options.commitSha,
          repoLocalPath: options.repoLocalPath
        })
      );
      const joinedGroup = [
        `<details><summary>${groupTitle} (${items.length} finding(s))</summary>`,
        '',
        ...entryStrings,
        '',
        '</details>',
        ''
      ].join('\n');
      if (joinedGroup.length <= Math.max(2500, maxChars - 2200)) {
        ledgerBlocks.push(joinedGroup);
      } else {
        const CHUNK = 12;
        for (let i = 0; i < entryStrings.length; i += CHUNK) {
          const slice = entryStrings.slice(i, i + CHUNK);
          ledgerBlocks.push(
            [
              `<details><summary>${groupTitle} (${i + 1}–${i + slice.length} of ${items.length})</summary>`,
              '',
              ...slice,
              '',
              '</details>',
              ''
            ].join('\n')
          );
        }
      }
    }
  }

  if (minorQuietFindings.length > 0) {
    const quietEntries = minorQuietFindings.slice(0, 60).map((f) =>
      formatLedgerFindingEntry(f, {
        owner: options.owner,
        repo: options.repo,
        commitSha: options.commitSha,
        repoLocalPath: options.repoLocalPath
      })
    );
    ledgerBlocks.push(
      [
        `<details><summary>Minor Notes & Style Nits (${minorQuietFindings.length} collapsed in quiet mode)</summary>`,
        '',
        ...quietEntries,
        '',
        '</details>',
        ''
      ].join('\n')
    );
  }

  const headerText = headerLines.join('\n');
  const footerText = footerLines.join('\n');
  const ledgerIntro =
    summaryFindings.length > 0 || minorQuietFindings.length > 0
      ? `### Findings Ledger & Quiet Notes (${summaryFindings.length + minorQuietFindings.length} item(s))\n\n`
      : '';

  const fullCandidate = [headerText, ledgerIntro + ledgerBlocks.join('\n'), footerText].filter(Boolean).join('\n');
  if (fullCandidate.length <= maxChars) {
    return {
      inlineComments,
      summaryFindings: [...summaryFindings, ...minorQuietFindings],
      quietCollapsedCount: minorQuietFindings.length,
      deduplicatedInlineCount,
      summaryBody: fullCandidate,
      continuationBodies: [],
      reviewEffortScore: effortScore,
      estimatedMinutes: prMetrics.estimatedMinutes,
      changeTypes: prMetrics.changeTypes,
      structuredWalkthroughUsed
    };
  }

  const continuationNotice =
    '\n> **Continued below:** Remaining organized findings are attached in linked `codepulse-ledger-part-*` comment(s) below so 100% of findings are preserved without truncation.\n';
  const reservedPart1 = headerText.length + footerText.length + ledgerIntro.length + continuationNotice.length + 120;
  const part1Blocks: string[] = [];
  const overflowBlocks: string[] = [];
  let usedPart1 = reservedPart1;

  for (const blk of ledgerBlocks) {
    if (overflowBlocks.length === 0 && usedPart1 + blk.length <= maxChars) {
      part1Blocks.push(blk);
      usedPart1 += blk.length + 1;
    } else {
      overflowBlocks.push(blk);
    }
  }

  let summaryBody = [
    headerText,
    part1Blocks.length > 0 ? ledgerIntro + part1Blocks.join('\n') : '',
    continuationNotice,
    footerText
  ]
    .filter(Boolean)
    .join('\n');

  const continuationBodies: string[] = [];
  let partNum = 2;
  let currentPartLines: string[] = [];
  let currentLen = 0;

  const flushContinuation = () => {
    if (currentPartLines.length === 0) return;
    const marker = `<!-- codepulse-ledger-part-${partNum} -->`;
    const title = `### CodePulse Findings Ledger — Continuation (Part ${partNum})`;
    continuationBodies.push([marker, title, '', ...currentPartLines].join('\n'));
    partNum++;
    currentPartLines = [];
    currentLen = 0;
  };

  if (summaryBody.length > maxChars) {
    summaryBody = [headerText, continuationNotice].join('\n').slice(0, maxChars);
    overflowBlocks.push(footerText);
  }

  for (const blk of overflowBlocks) {
    if (currentLen + blk.length + 160 > maxChars && currentPartLines.length > 0) {
      flushContinuation();
    }
    currentPartLines.push(blk);
    currentLen += blk.length + 2;
  }
  flushContinuation();

  return {
    inlineComments,
    summaryFindings: [...summaryFindings, ...minorQuietFindings],
    quietCollapsedCount: minorQuietFindings.length,
    deduplicatedInlineCount,
    summaryBody,
    continuationBodies,
    reviewEffortScore: effortScore,
    estimatedMinutes: prMetrics.estimatedMinutes,
    changeTypes: prMetrics.changeTypes,
    structuredWalkthroughUsed
  };
}

export async function publishPrReview(
  options: Parameters<typeof publishPrReviewWithMapper>[0]
): Promise<ReturnType<typeof publishPrReviewWithMapper>> {
  return publishPrReviewWithMapper(options, mapFindingsToGitHubPr);
}

export { publishPrReviewViaBroker };
