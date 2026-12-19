import path from 'node:path';
import { buildDataExposureMap } from '../audit/reachability.js';
import type { ReviewFinding, ReviewOutput } from '../types/review.js';
import { escapeHtml, maskSecrets, safeResolveInside, writeFileAtomic } from '../utils/platform.js';

export interface MarkdownRenderContext {
  repoName: string;
  branch?: string;
  prNumber?: number;
  mode: string;
  target: string;
  createdAt?: string;
}

function sanitizeToken(value: string): string {
  const replaced = value.replace(/[^A-Za-z0-9._-]+/g, '-');
  let start = 0;
  let end = replaced.length;
  while (start < end && replaced[start] === '-') start++;
  while (end > start && replaced[end - 1] === '-') end--;
  return replaced.slice(start, end) || 'default';
}

/**
 * Expand filename template variables (`{repo}`, `{branch}`, `{pr}`, `{date}`, `{mode}`)
 * safely, preventing directory escapes inside the filename segment.
 */
export function renderExportFilename(
  template: string,
  ctx: MarkdownRenderContext
): string {
  const dateStr = (ctx.createdAt ?? new Date().toISOString()).slice(0, 10);
  const replaced = template
    .replace(/\{repo\}/g, sanitizeToken(ctx.repoName))
    .replace(/\{branch\}/g, sanitizeToken(ctx.branch ?? 'local'))
    .replace(/\{pr\}/g, ctx.prNumber ? `pr-${ctx.prNumber}` : 'local')
    .replace(/\{date\}/g, dateStr)
    .replace(/\{mode\}/g, sanitizeToken(ctx.mode));

  const clean = replaced.endsWith('.md') ? replaced : `${replaced}.md`;
  return clean;
}

/**
 * Render a complete CodePulse ReviewOutput into clean, human-readable Markdown
 * with Feedback Ladders, Blast Radius details, Debate arguments, and Mermaid graph.
 */
export function renderReviewMarkdown(
  output: ReviewOutput,
  ctx: MarkdownRenderContext
): string {
  const lines: string[] = [];
  const gateBadge = output.merge_gate.passed ? 'PASS' : 'BLOCKED';

  lines.push(`# CodePulse Review Report — ${ctx.repoName}`);
  lines.push('');
  lines.push(`- **Target:** \`${ctx.target}\` | **Mode:** \`${ctx.mode}\` | **Branch:** \`${ctx.branch ?? 'HEAD'}\`${ctx.prNumber ? ` | **PR:** #${ctx.prNumber}` : ''}`);
  lines.push(`- **Verdict:** \`${output.verdict.toUpperCase()}\` | **Merge Gate:** \`${gateBadge}\` (${output.merge_gate.blockers_count} Critical, ${output.merge_gate.high_count} High)`);
  if (output.pipelineMetrics) {
    const pm = output.pipelineMetrics;
    const totalStages = pm.stagesTotal ?? Math.max(7, pm.stagesCompleted);
    const scanStateLabel = pm.scanStatus ? ` | **Scan Status:** \`${pm.scanStatus.toUpperCase()}\`` : '';
    const skipLabel = pm.filesSkippedBuildVendor ? ` | **Skipped (build/vendor):** \`${pm.filesSkippedBuildVendor}\`` : '';
    const dedupLabel = pm.deduplicatedCount ? ` | **Deduplicated:** \`${pm.deduplicatedCount}\`` : '';
    const fwLabel = pm.frameworkDetected ? ` | **Stack:** \`${pm.frameworkDetected}\`` : '';
    lines.push(
      `- **${totalStages}-Stage Pipeline:** \`${pm.stagesCompleted}/${totalStages} stages\`${scanStateLabel}${fwLabel} | **AI-Audited Files:** \`${pm.filesAuditedByAi}/${pm.totalEligibleFiles}\`${skipLabel}${dedupLabel} | **Tokens Used:** \`${pm.actualTokensUsed.toLocaleString()}\` | **Agent-2 Verified / Refuted:** \`${pm.agent2VerifiedCount} / ${pm.agent2RefutedCount}\`${pm.budgetWarning ? ` | **Budget Notice:** ${pm.budgetWarning}` : ''}`
    );
    if (pm.partialCoverageWarning) {
      lines.push(`- **Coverage Notice:** ${pm.partialCoverageWarning}`);
    }
  }
  lines.push(`- **Generated:** ${ctx.createdAt ?? new Date().toISOString()}`);
  lines.push('');
  if (output.pipelineMetrics?.executiveHealthScore) {
    const hs = output.pipelineMetrics.executiveHealthScore;
    lines.push('## Executive Health Score');
    lines.push('');
    lines.push('| Dimension | Score |');
    lines.push('| --- | ---: |');
    lines.push(`| **Overall** | **${hs.overall}/100** |`);
    lines.push(`| Security | ${hs.security}/100 |`);
    lines.push(`| Privacy / Compliance | ${hs.privacy}/100 |`);
    lines.push(`| Reliability | ${hs.reliability}/100 |`);
    lines.push(`| Performance | ${hs.performance}/100 |`);
    lines.push(`| SEO / GEO | ${hs.seoGeo}/100 |`);
    lines.push(`| Architecture | ${hs.architecture}/100 |`);
    lines.push('');
  }
  lines.push('## Summary');
  lines.push('');
  lines.push(output.summary);
  lines.push('');

  if (output.findings.length === 0) {
    lines.push('## Findings');
    lines.push('');
    lines.push('No issues found matching the configured thresholds.');
  } else {
    const groups: Array<{ label: string; items: ReviewFinding[] }> = [
      { label: 'Blocker / Critical', items: output.findings.filter((f) => f.severity === 'critical') },
      { label: 'Important / Major', items: output.findings.filter((f) => f.severity === 'high') },
      { label: 'Minor', items: output.findings.filter((f) => f.severity === 'medium') },
      { label: 'Nit / Optional', items: output.findings.filter((f) => f.severity === 'low') }
    ];

    lines.push('## Findings');
    lines.push('');
    for (const group of groups) {
      if (group.items.length === 0) continue;
      lines.push(`### ${group.label} (${group.items.length})`);
      lines.push('');
      for (const f of group.items) {
        lines.push(`#### [${f.severity.toUpperCase()}] ${f.title}`);
        lines.push(`- **Location:** \`${f.file}:${f.line_start}${f.line_end !== f.line_start ? `-${f.line_end}` : ''}\`${f.symbol ? ` (\`${f.symbol}\`)` : ''}`);
        lines.push(`- **Category:** \`${f.category}\` | **Confidence:** ${Math.round(f.confidence * 100)}% | **Verification:** \`${f.verificationStatus ?? 'unverified'}\` | **Status:** \`${f.status}\` | **Source:** \`${f.corroborated_by?.length ? f.corroborated_by.join(', ') : f.source}\`${f.cveId ? ` | **CVE:** \`${f.cveId}\`` : ''}${f.cisaKev ? ' | **CISA KEV:** `ACTIVELY EXPLOITED`' : ''}${typeof f.epssScore === 'number' ? ` | **EPSS:** ${(f.epssScore * 100).toFixed(1)}%` : ''}`);
        lines.push(`- **Blast Radius Risk:** ${f.blast_radius.risk_score}/100${f.blast_radius.direct_callers.length ? ` | Callers: ${f.blast_radius.direct_callers.slice(0, 4).join(', ')}` : ''}`);
        lines.push('');
        lines.push(f.body);
        lines.push('');
        lines.push(`**Recommendation:** ${f.recommendation}`);
        if (f.debate && (f.debate.reviewer_argument || f.debate.skeptic_argument)) {
          lines.push('');
          lines.push(`> **Debate (${f.debate.status}):**`);
          if (f.debate.reviewer_argument) lines.push(`> - Reviewer: ${f.debate.reviewer_argument}`);
          if (f.debate.skeptic_argument) lines.push(`> - Skeptic: ${f.debate.skeptic_argument}`);
          if (f.debate.resolution_note) lines.push(`> - Resolution: ${f.debate.resolution_note}`);
        }
        if (f.patch_suggestion) {
          lines.push('');
          lines.push('```diff');
          lines.push(f.patch_suggestion);
          lines.push('```');
        }
        lines.push('');
      }
    }
  }

  // Deduplicated Mermaid impact graph: one stable node ID per normalized file path, unique edges only
  const impactedFindings = output.findings
    .filter((f) => f.blast_radius.impacted_files.length > 0)
    .slice(0, 12);
  if (impactedFindings.length > 0) {
    lines.push('## Blast Radius Map');
    lines.push('');
    lines.push('```mermaid');
    lines.push('flowchart LR');
    const safeMmd = (s: string) =>
      String(s || '')
        .replace(/\r?\n/g, ' ')
        .replace(/["`]/g, "'")
        .replace(/\[/g, '&#91;')
        .replace(/\]/g, '&#93;')
        .replace(/\(/g, '&#40;')
        .replace(/\)/g, '&#41;')
        .replace(/;/g, ',');
    const nodeIds = new Map<string, string>();
    const emittedNodes = new Set<string>();
    const emittedEdges = new Set<string>();
    const getNodeId = (rawPath: string): string => {
      const norm = rawPath.replace(/\\/g, '/');
      let id = nodeIds.get(norm);
      if (!id) {
        id = `N${nodeIds.size}`;
        nodeIds.set(norm, id);
      }
      if (!emittedNodes.has(id)) {
        emittedNodes.add(id);
        lines.push(`  ${id}["${safeMmd(norm)}"]`);
      }
      return id;
    };
    for (const f of impactedFindings) {
      const srcId = getNodeId(f.file);
      for (const imp of f.blast_radius.impacted_files.slice(0, 3)) {
        const dstId = getNodeId(imp);
        if (srcId === dstId) continue;
        const edgeKey = `${srcId}->${dstId}`;
        if (emittedEdges.has(edgeKey)) continue;
        emittedEdges.add(edgeKey);
        lines.push(`  ${srcId} --> ${dstId}`);
      }
    }
    lines.push('```');
    lines.push('');
  }

  lines.push('## Next Steps');
  lines.push('');
  for (const step of output.next_steps) {
    lines.push(`- ${step}`);
  }

  return maskSecrets(lines.join('\n') + '\n');
}

/**
 * Safely save a Markdown report strictly inside `exportRoot` (enforcing path traversal checks).
 */
export async function saveMarkdownReport(options: {
  exportRoot: string;
  relativeTarget?: string;
  filenameTemplate?: string;
  output: ReviewOutput;
  context: MarkdownRenderContext;
}): Promise<string> {
  const {
    exportRoot,
    relativeTarget,
    filenameTemplate = '{repo}-{branch}-{date}-{mode}.md',
    output,
    context
  } = options;

  const targetName = relativeTarget ?? renderExportFilename(filenameTemplate, context);
  const safeRoot = path.resolve(exportRoot);
  const absTarget = safeResolveInside(safeRoot, targetName);
  const markdown = renderReviewMarkdown(output, context);
  await writeFileAtomic(absTarget, markdown, safeRoot);
  return absTarget;
}

function renderRowTags(f: ReviewFinding): string {
  return f.compliance_tags?.length ? `<div class="tags">${escapeHtml(f.compliance_tags.join(' · '))}</div>` : '';
}

/**
 * Render a print-ready HTML Executive Audit report suitable for Electron `printToPDF`
 * or browser Print-to-PDF fallback. All secrets are scrubbed via `maskSecrets()`.
 */
export function renderExecutiveAuditHtml(
  output: ReviewOutput,
  context: MarkdownRenderContext & { compliancePacks?: string[] }
): string {
  const counts = {
    critical: output.findings.filter((f) => f.severity === 'critical' && f.status !== 'dismissed').length,
    high: output.findings.filter((f) => f.severity === 'high' && f.status !== 'dismissed').length,
    medium: output.findings.filter((f) => f.severity === 'medium' && f.status !== 'dismissed').length,
    low: output.findings.filter((f) => f.severity === 'low' && f.status !== 'dismissed').length
  };
  const penalty = counts.critical * 22 + counts.high * 10 + counts.medium * 4 + counts.low;
  const pulseScore = Math.max(0, Math.min(100, 100 - penalty));

  const rows = output.findings
    .slice(0, 120)
    .map(
      (f) => `<tr>
      <td><span class="sev ${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
      <td><code>${escapeHtml(maskSecrets(f.file))}:${f.line_start}</code></td>
      <td>${escapeHtml(maskSecrets(f.title))}${renderRowTags(f)}</td>
      <td>${escapeHtml(f.reachability ?? 'internal_callable')}</td>
      <td>${escapeHtml(maskSecrets(f.recommendation))}</td>
    </tr>`
    )
    .join('\n');

  const exposureMap = buildDataExposureMap(output.findings);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CodePulse Executive Audit — ${escapeHtml(context.repoName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 32px; line-height: 1.45; }
  header { display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 22px; }
  .meta { font-size: 12px; color: #475569; }
  .cards { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 20px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .card .k { font-size: 11px; text-transform: uppercase; color: #475569; }
  .card .v { font-size: 20px; font-weight: 700; margin-top: 4px; }
  .exposure { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; margin-bottom: 18px; background: #f8fafc; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #e2e8f0; font-weight: 600; }
  .sev { font-weight: 700; padding: 2px 6px; border-radius: 4px; font-size: 10px; }
  .sev.critical { background: #fee2e2; color: #991b1b; }
  .sev.high { background: #ffedd5; color: #9a3412; }
  .sev.medium { background: #fef9c3; color: #854d0e; }
  .sev.low { background: #e0f2fe; color: #075985; }
  .tags { font-size: 10px; color: #4f46e5; margin-top: 3px; }
  @media print { body { margin: 14px; } }
</style>
</head>
<body>
  <header>
    <div>
      <h1>CodePulse Executive Security &amp; Quality Audit</h1>
      <div class="meta">Repo: <strong>${escapeHtml(context.repoName)}</strong> · Mode: ${escapeHtml(context.mode)} · Target: ${escapeHtml(context.target)} · Date: ${new Date().toISOString().slice(0, 10)}</div>
    </div>
    <div class="meta">Merge Gate: <strong>${output.merge_gate.passed ? 'PASSED' : 'NEEDS ATTENTION'}</strong></div>
  </header>
  <section class="cards">
    <div class="card"><div class="k">Pulse Score</div><div class="v">${pulseScore}/100</div></div>
    <div class="card"><div class="k">Critical</div><div class="v">${counts.critical}</div></div>
    <div class="card"><div class="k">High</div><div class="v">${counts.high}</div></div>
    <div class="card"><div class="k">Medium / Low</div><div class="v">${counts.medium + counts.low}</div></div>
    <div class="card"><div class="k">Patch Coverage</div><div class="v">${output.patchCoveragePercent !== undefined ? `${output.patchCoveragePercent}%` : '—'}</div></div>
  </section>
  <p>${escapeHtml(maskSecrets(output.summary))}</p>
  ${context.compliancePacks?.length ? `<p class="meta">Compliance Packs: ${escapeHtml(context.compliancePacks.join(', '))}</p>` : ''}
  <section class="exposure">
    <strong>Sensitive Data Exposure Map:</strong>
    PII: ${exposureMap.byClass.PII} · PCI: ${exposureMap.byClass.PCI} · PHI: ${exposureMap.byClass.PHI} · CREDENTIAL: ${exposureMap.byClass.CREDENTIAL} · External-Reachable Sensitive Flows: <strong>${exposureMap.externalSensitiveCount}</strong>
  </section>
  <table>
    <thead><tr><th>Severity</th><th>Location</th><th>Finding</th><th>Reachability &amp; Data Class</th><th>Recommendation</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5">No open findings verified.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}
