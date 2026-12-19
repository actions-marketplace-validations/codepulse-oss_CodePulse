import { FileTree } from '@pierre/trees';
import { Virtualizer, elementScroll, observeElementOffset, observeElementRect } from '@tanstack/virtual-core';
import { api, showToast, withButtonLoading } from './api';
import { getCoveragePriorityMeta, renderFindingsTableView } from './components/findings-table';
import { renderInlinePatchPreview } from './diff-viewer';
import { cockpitBus } from './event-bus';
import { escapeHtml, state, t, type FindingItem } from './types';

const MAX_ITEMS_PER_GROUP_WINDOW = 60;
const groupRenderLimits = new Map<string, number>();
let activeVirtualizer: Virtualizer<HTMLElement, Element> | null = null;
let activeQuickChip: 'all' | 'blockers' | 'corroborated' | 'autofixable' | 'verified_fixed' = 'all';
let findingsLayoutMode: 'list' | 'table' = 'list';

export function setFindingsLayoutMode(mode: 'list' | 'table'): void {
  findingsLayoutMode = mode;
  const btnList = document.getElementById('findingsViewListBtn');
  const btnTable = document.getElementById('findingsViewTableBtn');
  btnList?.classList.toggle('btn-primary', mode === 'list');
  btnList?.classList.toggle('btn-ghost', mode !== 'list');
  btnTable?.classList.toggle('btn-primary', mode === 'table');
  btnTable?.classList.toggle('btn-ghost', mode !== 'table');
  void renderSelectedJob();
}

export function syncBulkSelectionBar(): void {
  const bar = document.getElementById('bulkSelectionBar');
  const countEl = document.getElementById('bulkSelectionCount');
  if (!bar || !countEl) return;
  const count = state.selectedFindingIds.length;
  bar.classList.toggle('hidden', count === 0);
  countEl.textContent = `${count} selected`;
}

export function setQuickFilterChip(chip: 'all' | 'blockers' | 'corroborated' | 'autofixable' | 'verified_fixed'): void {
  activeQuickChip = chip;
  document.querySelectorAll('#findingsQuickFilters .quick-chip-btn').forEach((btn) => {
    btn.classList.toggle('active', (btn as HTMLElement).dataset.qchip === chip);
  });
  void renderSelectedJob();
}

export function renderLiveJobStepperBanner(
  banner: HTMLElement,
  job: { id: string; status: string; progress?: number; currentStep?: string; startedAt?: string | null; createdAt?: string | null }
): void {
  const pct = Math.max(0, Math.min(100, Number(job.progress ?? 0)));
  const stepText = String(job.currentStep || '');
  const stageIdx =
    /gate|receipt|score|final/i.test(stepText) || pct >= 90 ? 6
      : /variant|hunt|budget/i.test(stepText) || pct >= 78 ? 5
        : /skeptic|verif|debate|cross/i.test(stepText) ? 4
          : /slice\s+\w+|2a_2b|persona/i.test(stepText) ? 3
            : pct >= 62 ? 4
              : /ai|chunk|batched|model|audit/i.test(stepText) || pct >= 40 ? 3
                : /sast|scanner|osv|secret|seo|slop|radar/i.test(stepText) || pct >= 22 ? 2
                  : /ast|tree|graph|parse/i.test(stepText) || pct >= 10 ? 1
                    : 0;
  const stages = ['Clone/Diff', 'AST Graph', 'SAST & Scanners', 'AI Audit', 'Cross-Check', 'Variant Hunt', 'Gate'];
  const startRef = job.startedAt || job.createdAt || new Date().toISOString();
  const ms = Math.max(0, Date.now() - new Date(startRef).getTime());
  const secs = Math.floor(ms / 1000);
  const mm = String(Math.floor(secs / 60)).padStart(2, '0');
  const ss = String(secs % 60).padStart(2, '0');
  banner.className = 'banner muted-banner';
  banner.innerHTML = `
    <div class="finding-top" style="gap:8px">
      <span><strong>${job.status === 'queued' ? 'Queued' : `Running (${pct}%)`}:</strong> ${escapeHtml(stepText || 'Preparing scan pipeline...')}</span>
      <span class="row-gap">
        <span class="pill pill-accent mono" data-job-elapsed="${escapeHtml(job.id)}">⏱ Elapsed: ${mm}:${ss}</span>
        <button type="button" class="btn btn-xs btn-danger" onclick="cancelJob('${escapeHtml(job.id)}', this)">Cancel</button>
      </span>
    </div>
    <div class="scan-stepper">${stages
      .map((s, idx) => `<span class="scan-step-chip ${idx < stageIdx ? 'done' : idx === stageIdx ? 'active' : ''}">${idx + 1}. ${s}</span>`)
      .join('')}</div>`;
}

export function getFindingDomainKey(f: FindingItem): string {
  const rid = String(f.rule_id || '');
  if (rid.startsWith('OSV-') || rid.includes('CVE-')) return 'cves';
  if (rid.startsWith('CP-SLOP-')) return 'slop';
  if (f.category === 'llm-security') return 'llm-security';
  if (f.category === 'testing') return 'testing';
  if (f.category === 'security' || f.category === 'auth') return 'security-auth';
  if (f.category === 'migration-drift' || f.category === 'architecture') return 'drift';
  if (f.category === 'performance' || f.category === 'concurrency') return 'perf';
  if (f.category === 'reliability' || f.category === 'logic' || f.category === 'finance' || f.category === 'null-safety') return 'reliability';
  if (f.category === 'accessibility') return 'a11y';
  if (f.category === 'env-config' || f.category === 'iac-docker') return 'env-ci';
  if (f.category === 'seo' || f.category === 'geo') return 'seo-geo';
  return 'quality';
}

export function getCategoryMeta(groupKey: string): { tag: string; label: string } {
  const map: Record<string, { tag: string; label: string }> = {
    'security-auth': { tag: 'SEC', label: 'Security & Auth' },
    'llm-security': { tag: 'LLM', label: 'OWASP LLM Top 10 (2025)' },
    testing: { tag: 'TEST', label: 'Test Suite & Risk Coverage' },
    cves: { tag: 'CVE', label: 'Dependency CVEs' },
    slop: { tag: 'SLOP', label: 'AI Hallucination & Slop' },
    drift: { tag: 'API', label: 'Cross-Layer Drift' },
    perf: { tag: 'PERF', label: 'Performance & N+1' },
    reliability: { tag: 'REL', label: 'Reliability & Logic' },
    a11y: { tag: 'A11Y', label: 'Accessibility' },
    'env-ci': { tag: 'ENV', label: 'Environment & CI' },
    'seo-geo': { tag: 'GEO', label: 'SEO & GEO' },
    quality: { tag: 'QUAL', label: 'Dead Code & Quality' }
  };
  return map[groupKey] || { tag: 'ITEM', label: String(groupKey).toUpperCase() };
}

export function setAllFindingsExpanded(expand: boolean): void {
  document.querySelectorAll('#findingsList details').forEach((d) => {
    (d as HTMLDetailsElement).open = expand;
  });
}

export function showMoreInGroup(groupKey: string): void {
  const prev = groupRenderLimits.get(groupKey) ?? MAX_ITEMS_PER_GROUP_WINDOW;
  groupRenderLimits.set(groupKey, prev + 80);
  void renderSelectedJob();
}

export async function toggleWalkthroughMode(btnEl?: HTMLElement | null): Promise<void> {
  const panel = document.getElementById('walkthroughPanel');
  if (!panel || !state.selectedJobId) return;
  if (!panel.classList.contains('hidden')) {
    panel.classList.add('hidden');
    return;
  }
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ totalFiles: number; groups: Array<{ step: number; title: string; summary: string; files: string[] }> }>(
      `/api/jobs/${encodeURIComponent(state.selectedJobId!)}/walkthrough`
    );
    const groups = res.groups || [];
    panel.classList.remove('hidden');
    if (groups.length === 0) {
      panel.innerHTML = '<div class="muted">No modified files mapped for walkthrough yet.</div>';
      return;
    }
    panel.innerHTML = `
      <div class="card-header">
        <strong>30-Second Guided Walkthrough (Architectural Story Order · ${res.totalFiles} file(s))</strong>
        <button type="button" class="btn btn-xs btn-ghost" onclick="document.getElementById('walkthroughPanel').classList.add('hidden')">×</button>
      </div>
      <div class="walkthrough-layout">
        <div id="walkthroughTreeHost" class="pierre-tree-host"></div>
        <div class="walkthrough-steps" style="flex:1">
          ${groups
            .map(
              (g) => `
            <div class="walkthrough-step">
              <div><strong>${escapeHtml(g.title)}</strong></div>
              <div class="muted">${escapeHtml(g.summary)}</div>
              <div class="mono" style="font-size:10.5px;margin-top:4px">${g.files.slice(0, 5).map((f) => escapeHtml(f)).join(', ')}</div>
            </div>`
            )
            .join('')}
        </div>
      </div>`;

    const treeHost = document.getElementById('walkthroughTreeHost');
    const allPaths = Array.from(new Set(groups.flatMap((g) => g.files)));
    if (treeHost && allPaths.length > 0) {
      try {
        const tree = new FileTree({
          paths: allPaths,
          initialExpansion: 'open'
        });
        tree.render({ containerWrapper: treeHost });
        const jobRec =
          (state.selectedJobId && state.fullJobCache[state.selectedJobId]) ||
          state.jobs.find((j) => j.id === state.selectedJobId);
        const walkthroughFindings = jobRec?.resultJson?.findings || [];
        const fileCounts = new Map<string, { critHigh: number; warn: number }>();
        for (const f of walkthroughFindings) {
          const fp = String(f.file || '');
          const cur = fileCounts.get(fp) || { critHigh: 0, warn: 0 };
          if (f.severity === 'critical' || f.severity === 'high') cur.critHigh += 1;
          else cur.warn += 1;
          fileCounts.set(fp, cur);
        }
        const summaryChips = allPaths
          .filter((p) => {
            const c = fileCounts.get(p);
            return c && (c.critHigh > 0 || c.warn > 0);
          })
          .slice(0, 24)
          .map((p) => {
            const c = fileCounts.get(p)!;
            const badges = `${c.critHigh > 0 ? `<span class="sev-badge-inline crit">${c.critHigh}</span>` : ''}${c.warn > 0 ? `<span class="sev-badge-inline warn">${c.warn}</span>` : ''}`;
            return `<span class="tree-sev-chip" title="${escapeHtml(p)}">${escapeHtml(p.split('/').pop() || p)} ${badges}</span>`;
          })
          .join('');
        if (summaryChips) {
          const strip = document.createElement('div');
          strip.className = 'tree-sev-strip';
          strip.innerHTML = summaryChips;
          treeHost.appendChild(strip);
        }
      } catch {
        treeHost.innerHTML = `<div class="muted mono" style="font-size:11px">${allPaths.map((p) => escapeHtml(p)).join('<br/>')}</div>`;
      }
    }
  });
}

export function highlightActiveFindingRow(): void {
  if (activeVirtualizer && state.activeFindingIndex >= 0) {
    try {
      activeVirtualizer.scrollToIndex(state.activeFindingIndex, { align: 'auto' });
    } catch {
      /* ignore out-of-range virtualizer index */
    }
  }
  const rows = Array.from(document.querySelectorAll<HTMLElement>('.finding-acc[data-fidx]'));
  rows.forEach((el) => {
    const idx = Number(el.dataset.fidx);
    el.classList.toggle('kbd-active', idx === state.activeFindingIndex);
  });
  const activeEl = rows.find((el) => Number(el.dataset.fidx) === state.activeFindingIndex);
  if (activeEl) {
    activeEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
}

export async function renderSelectedJob(): Promise<void> {
  const summaryJob = state.jobs.find((j) => j.id === state.selectedJobId);
  const banner = document.getElementById('jobHeaderBanner');
  const list = document.getElementById('findingsList');
  const countLabel = document.getElementById('findingsCountLabel');
  if (!banner || !list) return;

  if (!summaryJob || state.findingsViewCleared) {
    banner.textContent = t('emptyFindingsBanner');
    list.innerHTML = '';
    state.visibleFindingIds = [];
    if (countLabel) countLabel.textContent = '';
    return;
  }

  let job = summaryJob;
  if (summaryJob.status === 'completed' && !summaryJob.resultJson) {
    if (!state.fullJobCache[summaryJob.id]) {
      const fullRes = await api<{ job?: typeof summaryJob }>(`/api/jobs/${summaryJob.id}`).catch(() => ({ job: undefined }));
      if (fullRes.job) state.fullJobCache[summaryJob.id] = fullRes.job;
    }
    job = state.fullJobCache[summaryJob.id] || summaryJob;
  }

  if (!job.resultJson) {
    if (job.status === 'running' || job.status === 'queued') {
      renderLiveJobStepperBanner(banner, job);
    } else {
      banner.textContent = `Job ${job.id}: ${job.status} (${job.currentStep || ''})`;
    }
    list.innerHTML = '';
    state.visibleFindingIds = [];
    syncBulkSelectionBar();
    if (countLabel) countLabel.textContent = '';
    return;
  }

  const out = job.resultJson;
  const groupBy = (document.getElementById('findingsGroupBy') as HTMLSelectElement | null)?.value || 'category';
  const sevFilter = (document.getElementById('findingsSeverityFilter') as HTMLSelectElement | null)?.value || 'all';
  const sortMode = (document.getElementById('findingsSortSelect') as HTMLSelectElement | null)?.value || 'severity';
  const diffMode = (document.getElementById('diffViewMode') as HTMLSelectElement | null)?.value || 'unified';
  const query = ((document.getElementById('findingsSearchInput') as HTMLInputElement | null)?.value || '').toLowerCase().trim();

  const sevRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  const visible = out.findings
    .filter((f) => {
      if (sevFilter === 'blockers' && f.severity !== 'critical' && f.severity !== 'high') return false;
      if (activeQuickChip === 'blockers' && f.severity !== 'critical' && f.severity !== 'high') return false;
      if (activeQuickChip === 'corroborated' && !(Array.isArray(f.corroborated_by) && f.corroborated_by.length >= 2)) return false;
      if (activeQuickChip === 'autofixable' && !f.patch_suggestion) return false;
      if (activeQuickChip === 'verified_fixed' && f.status !== 'verified_fixed') return false;
      if (query) {
        const hay = `${f.file} ${f.title} ${f.rule_id || ''} ${f.category} ${f.cveId || ''}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    })
    .sort((a, b) => {
      if (sortMode === 'kev_epss') {
        const kevDiff = Number(Boolean(b.cisaKev)) - Number(Boolean(a.cisaKev));
        if (kevDiff !== 0) return kevDiff;
        const epssDiff = (b.epssScore ?? 0) - (a.epssScore ?? 0);
        if (Math.abs(epssDiff) > 0.0001) return epssDiff;
      } else if (sortMode === 'blast') {
        const blastDiff = (b.blast_radius?.risk_score ?? 0) - (a.blast_radius?.risk_score ?? 0);
        if (blastDiff !== 0) return blastDiff;
      }
      return (sevRank[b.severity] ?? 0) - (sevRank[a.severity] ?? 0);
    });

  state.visibleFindingIds = visible.map((f) => f.id);
  syncBulkSelectionBar();
  if (state.activeFindingIndex >= state.visibleFindingIds.length) state.activeFindingIndex = 0;
  cockpitBus.emit('findings:updated', { jobId: job.id, count: visible.length });

  if (countLabel) countLabel.textContent = `${visible.length} / ${out.findings.length} shown`;

  const seoGeoHtml =
    out.seoScore !== undefined || out.geoScore !== undefined
      ? `<button type="button" class="pill pill-accent pill-btn" onclick="openSeoGeoFromJob('seo')" title="Open SEO checks in SEO, GEO & Page Vitals">SEO: ${out.seoScore ?? 100}/100 ↗</button> <button type="button" class="pill pill-ok pill-btn" onclick="openSeoGeoFromJob('geo')" title="Open GEO AI citability checks in SEO, GEO & Page Vitals">GEO AI: ${out.geoScore ?? 100}/100 ↗</button>`
      : '';
  const covHtml =
    out.patchCoveragePercent !== undefined
      ? `<span class="pill ${out.patchCoveragePercent >= 60 ? 'pill-ok' : 'pill-warn'}">Patch Cov: ${out.patchCoveragePercent}%</span>`
      : '';
  const pm = out.pipelineMetrics;
  const elapsedBannerText = pm?.elapsedMs
    ? `${(pm.elapsedMs / 1000).toFixed(1)}s`
    : job.startedAt && job.completedAt
      ? `${(Math.max(100, new Date(job.completedAt).getTime() - new Date(job.startedAt).getTime()) / 1000).toFixed(1)}s`
      : '';
  const traces = pm?.diagnosticTraces || [];
  const timings = pm?.stageTimings || [];
  const traceDetailsHtml =
    timings.length > 0 || traces.length > 0
      ? `<details class="pipeline-trace-drawer" style="margin-top:6px">
          <summary class="clickable muted mono" style="font-size:11px">Pipeline Telemetry &amp; Call Trace (${timings.length} stages · ${traces.length} traces)</summary>
          ${
            timings.length > 0
              ? `<div class="row-gap" style="margin:6px 0">${timings
                  .map((st) => `<span class="pill pill-muted mono">S${st.stage}: ${escapeHtml(st.name.split(' ')[0] || '')} ${st.durationMs}ms</span>`)
                  .join('')}</div>`
              : ''
          }
          ${
            traces.length > 0
              ? `<div class="md-table-wrap" style="max-height:180px;overflow:auto"><table class="mini-table">
                  <thead><tr><th>Stage</th><th>Batch</th><th>Scope</th><th>Provider</th><th>Status</th><th>Bytes</th><th>Outcome</th></tr></thead>
                  <tbody>${traces
                    .slice(-60)
                    .map(
                      (tr) => `<tr><td class="mono">S${tr.stage}</td><td class="mono">${tr.batch ?? '-'}</td><td class="mono">${escapeHtml(tr.fileRange || '-')}</td><td class="mono">${escapeHtml(tr.provider ? `${tr.provider}/${tr.model || ''}` : '-')}</td><td class="mono">${tr.status ?? '-'}</td><td class="mono">${tr.payloadBytes ?? '-'}</td><td><span class="pill ${tr.outcome === 'ok' || tr.outcome === 'skipped' ? 'pill-ok' : tr.outcome === 'bisected' ? 'pill-accent' : 'pill-warn'}">${escapeHtml(tr.outcome)}</span></td></tr>`
                    )
                    .join('')}</tbody></table></div>`
              : ''
          }
        </details>`
      : '';
  const modelPills = [
    pm?.discoveryModel ? `<span class="pill pill-muted mono" data-tip="Primary reviewer model used for this scan">Primary: ${escapeHtml(pm.discoveryModel)}</span>` : '',
    pm?.verifierModel && pm.verifierModel !== pm.discoveryModel
      ? `<span class="pill pill-accent mono" data-tip-key="agent2">Verifier: ${escapeHtml(pm.verifierModel)}</span>`
      : ''
  ].filter(Boolean).join('');
  const pipelineHtml = pm
    ? `<div class="row-gap" style="margin-top:6px;font-size:11.5px">
        <span class="pill pill-accent" data-tip-key="stages">Stages: ${pm.stagesCompleted}/7</span>
        ${modelPills}
        <span class="pill pill-muted mono" data-tip="Source files audited by AI out of eligible files">AI Files: ${pm.filesAuditedByAi}/${pm.totalEligibleFiles}</span>
        <span class="pill pill-muted mono" data-tip="Total LLM input + output tokens consumed">Tokens: ${Number(pm.actualTokensUsed || 0).toLocaleString()}</span>
        ${elapsedBannerText ? `<span class="pill pill-muted mono">Duration: ${elapsedBannerText}</span>` : ''}
        ${pm.filesPerMin ? `<span class="pill pill-muted mono">${pm.filesPerMin} files/min</span>` : ''}
        <span class="pill pill-ok" data-tip-key="agent2">Verified: ${pm.agent2VerifiedCount} · Refuted: ${pm.agent2RefutedCount}</span>
        ${pm.budgetStoppedEarly ? `<span class="pill pill-warn" data-tip="${escapeHtml(pm.budgetWarning || 'Configured token budget reached')}">Budget Cap Reached Early</span>` : ''}
      </div>${traceDetailsHtml}`
    : '';

  const prMetrics = (job as { prMetrics?: { reviewEffortScore?: number; estimatedMinutes?: number; changeTypes?: string[] } }).prMetrics;
  const prMetricsHtml = prMetrics
    ? `<span class="pill pill-accent" data-tip="Estimated PR review complexity">Effort ${prMetrics.reviewEffortScore || 1}/5 (~${prMetrics.estimatedMinutes || 1}m)</span>${(prMetrics.changeTypes || []).map((ct) => `<span class="pill pill-muted">${escapeHtml(ct)}</span>`).join('')}`
    : '';
  const partialMsg = (pm as { partialCoverageWarning?: string } | undefined)?.partialCoverageWarning;
  const aiWarningHtml =
    partialMsg
      ? `<div class="ai-zero-warning-banner" style="margin-top:8px;padding:7px 10px;border-radius:7px;border:1px solid var(--amber);background:rgba(245,158,11,0.12);font-size:12px"><strong>Partial AI Coverage:</strong> ${escapeHtml(partialMsg)}</div>`
      : pm?.lastAiError && pm.totalEligibleFiles > 0 && pm.filesAuditedByAi === 0
        ? `<div class="ai-zero-warning-banner" style="margin-top:8px;padding:7px 10px;border-radius:7px;border:1px solid var(--amber);background:rgba(245,158,11,0.12);font-size:12px"><strong>AI Warning:</strong> 0/${pm.totalEligibleFiles} eligible file(s) audited by AI — ${escapeHtml(pm.lastAiError)}</div>`
        : '';
  const prBatchBtnHtml =
    job.prNumber && out.findings.some((f) => f.status !== 'verified_fixed')
      ? `<button class="btn btn-sm btn-secondary" data-tip="Preview & atomically commit AST auto-fixes for PR blockers directly to the PR branch" onclick="openBatchPrAutofixModal('${job.id}', ${job.prNumber}, this)">Auto-Fix PR Blockers</button>`
      : '';
  banner.innerHTML = `
    <div class="finding-top">
      <div class="row-gap">
        <span class="pill ${out.merge_gate.passed ? 'pill-accent' : 'pill-warn'}" data-tip-key="verdict"><strong>Verdict:</strong> ${escapeHtml(out.verdict.toUpperCase())}</span>
        <span class="verdict-sep" aria-hidden="true">|</span>
        <strong data-tip-key="mergeGate">Merge Gate:</strong> <span class="pill ${out.merge_gate.passed ? 'pill-ok' : 'pill-danger'}" data-tip-key="mergeGate">${out.merge_gate.passed ? 'PASS' : 'BLOCKED'}</span>
        <span class="muted mono">(${out.merge_gate.blockers_count} Critical, ${out.merge_gate.high_count} High)</span>
        ${pm?.prScopeNote ? `<span class="pill pill-accent mono" title="${escapeHtml(pm.prScopeNote)}">${escapeHtml(pm.prEffectiveScope || 'PR Scope')}</span>` : ''}
        ${seoGeoHtml} ${covHtml} ${prMetricsHtml}
      </div>
      <div class="finding-actions" style="margin-top:0">
        ${prBatchBtnHtml}
        <button class="btn btn-sm btn-secondary" data-tip-key="walkthrough" onclick="toggleWalkthroughMode(this)">30s Walkthrough</button>
        <button class="btn btn-sm btn-ghost" data-tip-key="aiContext" onclick="copyCompressedAiContext(this)">Copy AI Context</button>
        <button class="btn btn-sm btn-secondary" onclick="copyReportMd('${job.id}', this)">Copy MD</button>
        <button class="btn btn-sm btn-secondary" data-tip-key="sarif" onclick="downloadSarif('${job.id}', this)">SARIF v2.1</button>
        <button class="btn btn-sm btn-secondary" onclick="exportJobMd('${job.id}', this)">Save .md</button>
        <button class="btn btn-sm btn-secondary" onclick="exportJobPdf('${job.id}', this)">Export PDF</button>
        <button class="btn btn-sm btn-secondary" data-tip-key="prReceipt" onclick="openPrReceiptModal('${job.id}', this)">PR Receipt</button>
        <button class="btn btn-sm btn-primary" data-tip-key="agentPrompt" onclick="copyAgentPrompt('${job.id}', this)">Copy Prompt for AI Agent</button>
      </div>
    </div>
    <div class="muted" style="margin-top:6px">${escapeHtml(out.summary)}</div>
    ${aiWarningHtml}
    ${pipelineHtml}`;

  const tableHost = document.getElementById('findingsTableView');
  if (findingsLayoutMode === 'table' && tableHost) {
    activeVirtualizer = null;
    list.classList.add('hidden');
    tableHost.classList.remove('hidden');
    renderFindingsTableView(visible, tableHost);
    return;
  }
  list.classList.remove('hidden');
  if (tableHost) tableHost.classList.add('hidden');

  if (visible.length === 0) {
    activeVirtualizer = null;
    list.innerHTML = '<div class="card muted">No open findings match this filter. Merge gate clear!</div>';
    return;
  }

  // @tanstack/virtual-core 60fps virtualized scroller for massive finding lists (>80 rows)
  if (visible.length > 80) {
    list.innerHTML = '<div class="virtual-scroll-viewport" id="virtualFindingsViewport"><div id="virtualFindingsInner" style="position:relative;width:100%"></div></div>';
    const scrollEl = document.getElementById('virtualFindingsViewport');
    const innerEl = document.getElementById('virtualFindingsInner');
    if (scrollEl && innerEl) {
      const renderWindow = () => {
        if (!activeVirtualizer) return;
        innerEl.style.height = `${activeVirtualizer.getTotalSize()}px`;
        const vItems = activeVirtualizer.getVirtualItems();
        innerEl.innerHTML = vItems
          .map((vi) => {
            const f = visible[vi.index]!;
            const isChecked = state.selectedFindingIds.includes(f.id);
            const sevCls = f.severity === 'critical' ? 'pill-danger' : f.severity === 'high' ? 'pill-warn' : f.severity === 'medium' ? 'pill-accent' : 'pill-muted';
            const corrTag = Array.isArray(f.corroborated_by) && f.corroborated_by.length >= 2
              ? `<span class="pill pill-success" title="${escapeHtml(f.corroborated_by.join(', '))}">${f.corroborated_by.length}+ Tools</span>`
              : '';
            return `<div class="finding-acc sev-${f.severity}" data-fidx="${vi.index}" data-fid="${escapeHtml(f.id)}" style="position:absolute;top:0;left:0;width:100%;transform:translateY(${vi.start}px);padding:6px 10px" onclick="openSplitDiffModal('${escapeHtml(f.id)}', this)">
              <div class="finding-row">
                <div class="finding-row-head">
                  <input type="checkbox" class="finding-select-cb" ${isChecked ? 'checked' : ''} onclick="event.stopPropagation(); toggleFindingSelected('${escapeHtml(f.id)}', this.checked)" />
                  <span class="pill ${sevCls}">${f.severity.toUpperCase()}</span>
                  ${corrTag}
                  <span class="finding-row-title">${escapeHtml(f.title)}</span>
                </div>
                <div class="finding-row-sub">
                  <span class="finding-row-loc">${escapeHtml(f.file)}:${f.line_start}</span>
                  <span class="pill pill-muted" data-tip-key="confidence">${Math.round(f.confidence * 100)}% conf</span>
                  <button type="button" class="btn btn-xs btn-ghost" onclick="event.stopPropagation(); copyFindingFixPrompt('${escapeHtml(f.id)}', this)">Copy Fix Prompt</button>
                </div>
              </div>
            </div>`;
          })
          .join('');
      };
      activeVirtualizer = new Virtualizer({
        count: visible.length,
        getScrollElement: () => scrollEl,
        estimateSize: () => 68,
        overscan: 10,
        observeElementRect,
        observeElementOffset,
        scrollToFn: elementScroll,
        onChange: () => renderWindow()
      });
      activeVirtualizer._didMount();
      activeVirtualizer._willUpdate();
      renderWindow();
      return;
    }
  }
  activeVirtualizer = null;

  const groups = new Map<string, FindingItem[]>();
  for (const f of visible) {
    const key = groupBy === 'severity' ? f.severity : groupBy === 'file' ? (f.file || 'workspace') : getFindingDomainKey(f);
    const arr = groups.get(key) || [];
    arr.push(f);
    groups.set(key, arr);
  }

  let globalIdx = 0;
  list.innerHTML = Array.from(groups.entries())
    .map(([groupKey, items]) => {
      const crit = items.filter((i) => i.severity === 'critical').length;
      const high = items.filter((i) => i.severity === 'high').length;
      const med = items.filter((i) => i.severity === 'medium').length;
      const meta =
        groupBy === 'severity'
          ? { tag: groupKey.slice(0, 4).toUpperCase(), label: groupKey.toUpperCase() }
          : groupBy === 'file'
            ? { tag: 'FILE', label: groupKey }
            : getCategoryMeta(groupKey);

      const chips = [
        crit ? `<span class="pill pill-danger">${crit} Critical</span>` : '',
        high ? `<span class="pill pill-warn">${high} High</span>` : '',
        med ? `<span class="pill pill-accent">${med} Medium</span>` : ''
      ]
        .filter(Boolean)
        .join(' ');

      const windowLimit = groupRenderLimits.get(groupKey) ?? MAX_ITEMS_PER_GROUP_WINDOW;
      const sliced = items.slice(0, windowLimit);
      const hiddenCount = Math.max(0, items.length - sliced.length);

      const rowsHtml = sliced
        .map((f) => {
          const rowIdx = globalIdx++;
          const sevCls =
            f.severity === 'critical'
              ? 'pill-danger'
              : f.severity === 'high'
                ? 'pill-warn'
                : f.severity === 'medium'
                  ? 'pill-accent'
                  : 'pill-muted';
          const debateHtml = f.debate
            ? `<details class="debate-proof">
          <summary>Debate Proof (${escapeHtml(f.debate.status || 'agreed')})</summary>
          <div class="debate-grid">
            <div class="debate-cell"><strong>Finder / Red Team</strong><p class="muted">${escapeHtml(f.debate.reviewer_argument || '')}</p></div>
            <div class="debate-cell"><strong>Skeptic / Defense</strong><p class="muted">${escapeHtml(f.debate.skeptic_argument || '')}</p></div>
            <div class="debate-cell"><strong>Judge Resolution</strong><p class="muted">${escapeHtml(f.debate.resolution_note || '')}</p></div>
          </div>
        </details>`
            : '';

          const reachCls =
            f.reachability === 'external_reachable'
              ? 'reach-external'
              : f.reachability === 'isolated_unreachable'
                ? 'reach-isolated'
                : 'reach-internal';
          const reachLabel =
            f.reachability === 'external_reachable'
              ? 'Externally Reachable'
              : f.reachability === 'isolated_unreachable'
                ? 'Unreachable (Dead Path)'
                : f.reachability === 'internal_only'
                  ? 'Internal Path'
                  : f.reachability || '';
          const reachTipKey =
            f.reachability === 'external_reachable'
              ? 'reach_external'
              : f.reachability === 'isolated_unreachable'
                ? 'reach_isolated'
                : 'reach_internal';
          const reachPill = f.reachability
            ? `<span class="reach-pill ${reachCls}" data-tip-key="${reachTipKey}">${escapeHtml(reachLabel)}</span>`
            : '';
          const compPills = (f.compliance_tags || []).slice(0, 3).map((tag) => `<span class="pill pill-accent" data-tip="Mapped security/compliance control framework">${escapeHtml(tag)}</span>`).join(' ');
          const archTag = f.archeology
            ? `<span class="pill pill-muted mono" data-tip="${escapeHtml(f.archeology.summary)}">${escapeHtml(f.archeology.commitSha)} · ${f.archeology.ageDays}d</span>`
            : '';
          const agent2Tag =
            f.debate?.resolution_note?.includes('✓ Verified by Agent-2') ||
            f.debate?.resolution_note?.includes('✓ Verified by Independent Verifier') ||
            f.debate?.status === 'agreed'
              ? `<span class="pill pill-success" data-tip-key="agent2">Independent Verifier Confirmed</span>`
              : f.debate?.status === 'contested'
                ? `<span class="pill pill-warn" data-tip="${escapeHtml(f.debate?.resolution_note || 'Contested by independent verifier')}">Contested by Verifier</span>`
                : '';

          const cveBtn = f.cveId
            ? `<button type="button" class="pill pill-accent clickable" onclick="event.stopPropagation(); openCveModal('${escapeHtml(f.cveId)}')" data-tip-key="cve">${escapeHtml(f.cveId)}</button>`
            : '';
          const kevTag = f.cisaKev
            ? `<span class="pill pill-kev" data-tip-key="kev">CISA KEV</span>`
            : '';
          const epssTag =
            typeof f.epssScore === 'number'
              ? `<span class="pill ${f.epssScore >= 0.35 ? 'pill-warn' : 'pill-muted'}" data-tip="FIRST EPSS 30-day exploitation probability (percentile ${Math.round((f.epssPercentile ?? 0) * 100)}%)">EPSS ${(f.epssScore * 100).toFixed(1)}%</span>`
              : '';
          const collapseLow =
            (f.severity === 'low' || (f.severity as string) === 'info') &&
            (document.getElementById('settingsCollapseLow') as HTMLInputElement | null)?.checked !== false;
          const autoExpand =
            !collapseLow &&
            (f.severity === 'critical' || f.severity === 'high') &&
            (document.getElementById('settingsAutoExpandHigh') as HTMLInputElement | null)?.checked === true;

          const corrTag = Array.isArray(f.corroborated_by) && f.corroborated_by.length >= 2
            ? `<span class="pill pill-success" data-tip="Confirmed independently by ${escapeHtml(f.corroborated_by.join(', '))}">${f.corroborated_by.length}+ Tools</span>`
            : '';
          const covMeta = getCoveragePriorityMeta(f);
          const covTag = covMeta.isUntested
            ? `<span class="pill ${covMeta.badgeClass}" data-tip="Prioritized because execution coverage is missing or 0%">${escapeHtml(covMeta.label)}</span>`
            : '';
          const isChecked = state.selectedFindingIds.includes(f.id);
          return `
      <details class="finding-acc sev-${f.severity} ${collapseLow ? 'low-finding-muted' : ''} ${rowIdx === state.activeFindingIndex ? 'kbd-active' : ''}" data-fidx="${rowIdx}" data-fid="${escapeHtml(f.id)}" ${autoExpand ? 'open' : ''}>
        <summary class="finding-row">
          <div class="finding-row-head">
            <input type="checkbox" class="finding-select-cb" ${isChecked ? 'checked' : ''} onclick="event.stopPropagation(); toggleFindingSelected('${escapeHtml(f.id)}', this.checked)" data-tip="Select finding for PR Feedback / Fix Contribution" />
            <span class="pill ${sevCls}">${f.severity.toUpperCase()}</span>
            ${kevTag}${epssTag}${cveBtn}${corrTag}
            <span class="finding-row-title">${escapeHtml(f.title)}</span>
          </div>
          <div class="finding-row-sub">
            <span class="finding-row-loc">${escapeHtml(f.file)}:${f.line_start}</span>
            ${agent2Tag}${covTag}${archTag}${reachPill}
            <span class="pill pill-muted" data-tip-key="confidence">${Math.round(f.confidence * 100)}% conf</span>
            <span class="pill pill-muted" data-tip-key="impact">Impact ${f.blast_radius.risk_score}/100</span>
            <span class="pill pill-muted">${escapeHtml(f.status === 'verified_fixed' ? 'Verified Fixed' : f.status)}</span>
          </div>
        </summary>
        <div class="finding-detail">
          <div class="finding-meta">
            <code>${escapeHtml(f.file)}:${f.line_start}${f.line_end !== f.line_start ? '-' + f.line_end : ''}</code>
            · Rule: <b>${escapeHtml(f.rule_id || f.source)}</b> · Blast Risk: <b>${f.blast_radius.risk_score}/100</b>
            ${f.call_path?.length ? `· Call Path: <code>${escapeHtml(f.call_path.join(' → '))}</code>` : ''}
            ${compPills ? ` <span class="row-gap">${compPills}</span>` : ''}
          </div>
          <div>${escapeHtml(f.body)}</div>
          ${
            f.call_path?.length
              ? `<div class="taint-path-strip" style="margin-top:6px;padding:6px 8px;border-radius:6px;background:var(--surface-2);font-size:11px"><strong>Taint Trace:</strong> ${f.call_path.map((hop) => `<code class="pill pill-muted">${escapeHtml(hop)}</code>`).join(' &rarr; ')}</div>`
              : ''
          }
          ${
            f.architectureSplitPlan
              ? `<details class="debate-proof" style="margin-top:6px"><summary>Architecture Auto-Split Plan (Instability I=${f.architectureSplitPlan.instabilityScore} · Ca=${f.architectureSplitPlan.ca} · Ce=${f.architectureSplitPlan.ce})</summary><div class="form-stack" style="margin-top:6px">${f.architectureSplitPlan.suggestedModules.map((m) => `<div class="list-item"><strong class="mono">${escapeHtml(m.targetFile)}</strong> <span class="muted">(${escapeHtml(m.symbols.join(', '))})</span><div class="muted">${escapeHtml(m.rationale)}</div></div>`).join('')}</div></details>`
              : ''
          }
          <div style="font-size:12px;margin-top:6px;color:var(--accent)"><b>Fix Recommendation:</b> ${escapeHtml(f.recommendation)}</div>
          ${f.patch_suggestion ? renderInlinePatchPreview(f.patch_suggestion, diffMode) : ''}
          ${debateHtml}
          <div id="ctx-${f.id}"></div>
          <div id="testgen-${f.id}"></div>
          <div class="finding-actions">
            <button class="btn btn-sm btn-primary" onclick="openSplitDiffModal('${f.id}', this)">Split Diff Viewer</button>
            <button class="btn btn-sm btn-ghost" onclick="copyFindingFixPrompt('${f.id}', this)" data-tip="Copy self-contained AI Fix Prompt for Claude Code / Cursor / Codex">Copy Fix Prompt</button>
            <button class="btn btn-sm btn-ghost" onclick="toggleFindingContext('${f.id}', this)">Inspect Source Lines</button>
            <button class="btn btn-sm btn-secondary" onclick="generateTestsForFinding('${escapeHtml(f.file)}', '${f.id}', this)">Generate Tests</button>
            <button class="btn btn-sm btn-secondary" onclick="autofixFinding('${f.id}', this)" data-tip="Attempt an isolated git worktree Auto-Fix">Auto-Fix (Worktree)</button>
            ${(f.severity === 'critical' || f.severity === 'high') ? `<button class="btn btn-sm btn-secondary" onclick="proveFindingUi('${f.id}', this)" data-i18n="btnProveFix" data-tip="Run Red->Green adversarial proof in an isolated git worktree">Prove &amp; Fix (Red&rarr;Green)</button><button class="btn btn-sm btn-ghost" onclick="proveExploitForFindingUi('${f.id}', this)" data-tip="Prove exploit pre-fix and verify blocked transition post-fix">Prove Exploit</button>` : ''}
            <button class="btn btn-sm btn-ghost" onclick="revalidateAction(['${f.id}'], this)">Revalidate</button>
            <button class="btn btn-sm btn-ghost" onclick="suppressToBaseline('${f.id}', this)">Baseline Suppress</button>
            <button class="btn btn-sm btn-ghost" onclick="dismissFindingToMemory('${f.id}', this)">${escapeHtml(t('btnDismissFalsePositive'))}</button>
          </div>
        </div>
      </details>`;
        })
        .join('');

      const moreBtn =
        hiddenCount > 0
          ? `<button type="button" class="btn btn-sm btn-ghost" style="margin:6px 10px" onclick="showMoreInGroup('${escapeHtml(groupKey)}')">Show +80 more (${hiddenCount} remaining)…</button>`
          : '';

      return `
      <details class="cat-group" open>
        <summary class="cat-summary">
          <span class="row-gap"><span class="kbd-hint">${escapeHtml(meta.tag)}</span><strong>${escapeHtml(meta.label)}</strong><span class="pill pill-muted">${items.length}</span></span>
          <span class="row-gap">${chips}</span>
        </summary>
        <div class="cat-items">${rowsHtml}${moreBtn}</div>
      </details>`;
    })
    .join('');
}

export async function downloadSarif(jobId?: string | null, btnEl?: HTMLElement | null): Promise<void> {
  const resolvedId = jobId || state.selectedJobId;
  if (!resolvedId) {
    showToast('warn', 'Run or select a scan first.');
    return;
  }
  await withButtonLoading(btnEl, async () => {
    const sarif = await api(`/api/jobs/${encodeURIComponent(resolvedId)}/sarif`);
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/sarif+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `codepulse-${resolvedId.slice(0, 8)}.sarif`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('ok', 'Downloaded SARIF v2.1.0 report.');
  });
}
