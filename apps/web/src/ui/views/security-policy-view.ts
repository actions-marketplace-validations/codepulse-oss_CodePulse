import * as echarts from 'echarts';
import { api, showToast, withButtonLoading } from '../api';
import { escapeHtml, state, type FindingItem } from '../types';
import { cacheGet, cacheSet } from '../cache-db';

function renderFindingsCompactList(findings: FindingItem[], emptyMsg: string): string {
  if (!findings || findings.length === 0) {
    return `<div class="muted">${escapeHtml(emptyMsg)}</div>`;
  }
  return findings
    .slice(0, 35)
    .map((f) => {
      const sevCls =
        f.severity === 'critical'
          ? 'pill-danger'
          : f.severity === 'high'
            ? 'pill-warn'
            : f.severity === 'medium'
              ? 'pill-info'
              : 'pill-muted';
      return `
        <div class="list-item">
          <div class="finding-top">
            <span><span class="pill ${sevCls}">${escapeHtml(f.severity.toUpperCase())}</span> <strong>${escapeHtml(f.title)}</strong></span>
            <span class="mono muted" style="font-size:11px">${escapeHtml(f.file)}:${f.line_start}</span>
          </div>
          <div class="muted" style="font-size:12px;margin-top:4px">${escapeHtml(f.body.slice(0, 260))}</div>
          <div style="font-size:11.5px;margin-top:4px;color:var(--accent)"><b>Recommendation:</b> ${escapeHtml(f.recommendation)}</div>
        </div>`;
    })
    .join('');
}

export async function runCrossLayerOracleUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ findings?: FindingItem[]; driftFindings?: FindingItem[]; oracleFindings?: FindingItem[]; error?: string }>(
      `/api/repos/${encodeURIComponent(repoId)}/cross-layer-oracle`,
      { method: 'POST', body: JSON.stringify({}) }
    );
    const out = document.getElementById('secOracleOutput');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error)}</div>`;
      return;
    }
    const items = res.findings || [];
    out.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill pill-muted">API Drift: ${(res.driftFindings || []).length}</span>
        <span class="pill pill-muted">Policy vs Code: ${(res.oracleFindings || []).length}</span>
      </div>
      ${renderFindingsCompactList(items, 'No cross-layer schema drift or policy-vs-code mismatches detected.')}`;
    showToast('ok', `Cross-Layer & Policy Oracle complete (${items.length} issue(s)).`);
  });
}

export async function loadRopaPiiMapUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      edges?: Array<{ sourceFile: string; piiClass: string; variable: string; sinkType: string; line: number; regulations: string[] }>;
      findings?: FindingItem[];
      error?: string;
    }>(`/api/repos/${encodeURIComponent(repoId)}/ropa`);
    const out = document.getElementById('secRopaOutput');
    const chartWrap = document.getElementById('secRopaSankeyChart');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error)}</div>`;
      return;
    }
    const edges = res.edges || [];
    const findings = res.findings || [];
    out.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill pill-info">${edges.length} PII flow edge(s)</span>
        <span class="pill ${findings.length > 0 ? 'pill-warn' : 'pill-ok'}">${findings.length} unmasked sink(s)</span>
      </div>
      ${renderFindingsCompactList(findings, 'No unmasked PII flows to logs/telemetry/external sinks detected.')}`;

    if (chartWrap) {
      if (edges.length === 0) {
        chartWrap.classList.add('hidden');
      } else {
        chartWrap.classList.remove('hidden');
        const nodesSet = new Set<string>();
        const linksMap = new Map<string, number>();
        for (const e of edges.slice(0, 60)) {
          const srcNode = `${e.piiClass}`;
          const midNode = `${e.sourceFile.split('/').pop() || e.sourceFile}`;
          const dstNode = `Sink: ${e.sinkType}`;
          nodesSet.add(srcNode);
          nodesSet.add(midNode);
          nodesSet.add(dstNode);
          const k1 = `${srcNode}->${midNode}`;
          const k2 = `${midNode}->${dstNode}`;
          linksMap.set(k1, (linksMap.get(k1) ?? 0) + 1);
          linksMap.set(k2, (linksMap.get(k2) ?? 0) + 1);
        }
        const chart = echarts.init(chartWrap);
        chart.setOption({
          tooltip: { trigger: 'item' },
          series: [
            {
              type: 'sankey',
              emphasis: { focus: 'adjacency' },
              data: Array.from(nodesSet).map((name) => ({ name })),
              links: Array.from(linksMap.entries()).map(([k, value]) => {
                const [source, target] = k.split('->');
                return { source, target, value };
              })
            }
          ]
        });
      }
    }
  });
}

export async function runMigrationReplayUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      pgliteReplayed?: boolean;
      statementsExecuted?: number;
      findings?: FindingItem[];
      error?: string;
    }>(`/api/repos/${encodeURIComponent(repoId)}/migrations/replay`, {
      method: 'POST',
      body: JSON.stringify({ enablePglite: true })
    });
    const out = document.getElementById('secMigrationOutput');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error)}</div>`;
      return;
    }
    const findings = res.findings || [];
    out.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill ${res.pgliteReplayed ? 'pill-ok' : 'pill-muted'}">${res.pgliteReplayed ? 'PGlite WASM Replayed' : 'Static SQL Audit'}</span>
        <span class="pill pill-muted">${res.statementsExecuted ?? 0} DDL statement(s)</span>
      </div>
      ${renderFindingsCompactList(findings, 'No destructive lock hazards, unindexed FKs, or broken RLS constraints found.')}`;
    showToast('ok', `Migration Replay finished (${findings.length} hazard(s)).`);
  });
}

export async function runFinOpsCicdLlmUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      finopsFindings?: FindingItem[];
      estimatedMonthlyDeltaUsd?: number;
      cicdFindings?: FindingItem[];
      llmFindings?: FindingItem[];
      findings?: FindingItem[];
      error?: string;
    }>(`/api/repos/${encodeURIComponent(repoId)}/finops-cicd-owasp`, {
      method: 'POST',
      body: JSON.stringify({})
    });
    const out = document.getElementById('secFinOpsOutput');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error)}</div>`;
      return;
    }
    const all = res.findings || [];
    await cacheSet(`finops:${repoId}`, res, 10 * 60_000);
    out.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill pill-muted">FinOps: ${(res.finopsFindings || []).length} (~$${Math.round(res.estimatedMonthlyDeltaUsd || 0)}/mo)</span>
        <span class="pill pill-muted">CI/CD: ${(res.cicdFindings || []).length}</span>
        <span class="pill pill-muted">OWASP LLM: ${(res.llmFindings || []).length}</span>
      </div>
      ${renderFindingsCompactList(all, 'No FinOps cost traps, CI supply-chain risks, or OWASP LLM vulnerabilities detected.')}`;
    showToast('ok', `FinOps + CI/CD + OWASP LLM audit complete (${all.length} finding(s)).`);
  });
}

export async function correlateIncidentUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  const trace = (document.getElementById('secIncidentTraceInput') as HTMLTextAreaElement | null)?.value.trim() || '';
  if (!trace) { showToast('warn', 'Paste a production stack trace or error log first.'); return; }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      correlation?: {
        suspectedRootCauseFiles?: Array<{ file: string; line?: number; score: number; reason: string }>;
        frames?: Array<{ file?: string; line?: number; symbol?: string }>;
        recentSuspiciousCommits?: Array<{ sha: string; author: string; subject: string }>;
        matchedFindings?: FindingItem[];
      };
      regressions?: Array<{ commitSha: string; subject: string; author: string; files: string[] }>;
      error?: string;
    }>('/api/incidents/correlate', {
      method: 'POST',
      body: JSON.stringify({ repoId, trace })
    });
    const out = document.getElementById('secIncidentOutput');
    if (!out) return;
    if (res.error || !res.correlation) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error || 'Correlation failed.')}</div>`;
      return;
    }
    const c = res.correlation;
    const suspects = c.suspectedRootCauseFiles || [];
    const commits = c.recentSuspiciousCommits || [];
    out.innerHTML = `
      <div class="form-stack" style="gap:6px">
        <div><strong>Top Root-Cause Suspects (${suspects.length})</strong></div>
        ${
          suspects.length === 0
            ? '<div class="muted">No repository files matched the stack frames directly.</div>'
            : suspects
                .slice(0, 8)
                .map(
                  (s) => `
                <div class="list-item">
                  <div class="finding-top"><code class="mono">${escapeHtml(s.file)}${s.line ? `:${s.line}` : ''}</code><span class="pill pill-danger">Score ${Math.round(s.score)}</span></div>
                  <div class="muted" style="font-size:11.5px">${escapeHtml(s.reason)}</div>
                </div>`
                )
                .join('')
        }
        ${
          commits.length > 0
            ? `<div><strong>Recent Commits Touching Trace Files</strong></div>${commits
                .slice(0, 5)
                .map((cm) => `<div class="list-item mono" style="font-size:11px">${escapeHtml(cm.sha.slice(0, 7))} · ${escapeHtml(cm.author)} · ${escapeHtml(cm.subject)}</div>`)
                .join('')}`
            : ''
        }
      </div>`;
  });
}

export async function verifyTicketCriteriaUi(btnEl?: HTMLElement | null): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) { showToast('warn', 'Select a repository first.'); return; }
  const ticketTitle = (document.getElementById('secTicketTitleInput') as HTMLInputElement | null)?.value.trim() || 'Feature Spec';
  const ticketText = (document.getElementById('secTicketBodyInput') as HTMLTextAreaElement | null)?.value.trim() || '';
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      totalCriteria?: number;
      satisfiedCount?: number;
      missingCount?: number;
      criteria?: Array<{ text: string; satisfied: boolean; matchedFiles?: string[] }>;
      findings?: FindingItem[];
      error?: string;
    }>('/api/tickets/verify', {
      method: 'POST',
      body: JSON.stringify({ repoId, ticketTitle, ticketText })
    });
    const out = document.getElementById('secTicketOutput');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error)}</div>`;
      return;
    }
    const list = res.criteria || [];
    out.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill pill-ok">Satisfied: ${res.satisfiedCount ?? 0}</span>
        <span class="pill ${(res.missingCount ?? 0) > 0 ? 'pill-warn' : 'pill-muted'}">Missing: ${res.missingCount ?? 0}</span>
      </div>
      ${
        list.length === 0
          ? '<div class="muted">No checklist items or acceptance criteria found in the input spec or docs/rfcs/.</div>'
          : list
              .map(
                (cr) => `
              <div class="list-item">
                <div class="finding-top">
                  <span>${escapeHtml(cr.text)}</span>
                  <span class="pill ${cr.satisfied ? 'pill-ok' : 'pill-warn'}">${cr.satisfied ? 'SATISFIED' : 'MISSING'}</span>
                </div>
              </div>`
              )
              .join('')
      }`;
  });
}

export async function initSecurityPolicyView(): Promise<void> {
  const repoId = state.selectedRepoId || state.repos[0]?.id;
  if (!repoId) return;
  const cached = await cacheGet<{ findings?: FindingItem[] }>(`finops:${repoId}`);
  const out = document.getElementById('secFinOpsOutput');
  if (cached?.findings && out && !out.dataset.populated) {
    out.dataset.populated = '1';
    out.innerHTML = renderFindingsCompactList(cached.findings, 'Cached scan summary empty.');
  }
}
