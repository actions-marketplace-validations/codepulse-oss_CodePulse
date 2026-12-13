import {
  columnFilteringFeature,
  constructTable,
  createColumnHelper,
  createFilteredRowModel,
  createSortedRowModel,
  filterFn_includesString,
  globalFilteringFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  tableFeatures,
  type SortingState
} from '@tanstack/table-core';
import { renderPhaseReactivity } from '@tanstack/table-core/reactivity';
import { batch, createAtom } from '@tanstack/store';
import { createHighlighterCore, type HighlighterCore } from 'shiki/core';
import { createJavaScriptRegexEngine } from 'shiki/engine/javascript';
import githubDark from '@shikijs/themes/github-dark';
import githubLight from '@shikijs/themes/github-light';
import langTs from '@shikijs/langs/typescript';
import langJs from '@shikijs/langs/javascript';
import langSql from '@shikijs/langs/sql';
import langPy from '@shikijs/langs/python';
import langJson from '@shikijs/langs/json';
import langYaml from '@shikijs/langs/yaml';
import langDiff from '@shikijs/langs/diff';
import { escapeHtml, state, type FindingItem } from '../types';
import { api, showToast, withButtonLoading } from '../api';

let shikiPromise: Promise<HighlighterCore> | null = null;

async function getHighlighter(): Promise<HighlighterCore> {
  if (!shikiPromise) {
    shikiPromise = createHighlighterCore({
      themes: [githubDark, githubLight],
      langs: [langTs, langJs, langSql, langPy, langJson, langYaml, langDiff],
      engine: createJavaScriptRegexEngine()
    });
  }
  return shikiPromise;
}

export function inferLanguageFromPath(filePath: string): string {
  const lower = String(filePath || '').toLowerCase();
  if (lower.endsWith('.ts') || lower.endsWith('.tsx') || lower.endsWith('.mts')) return 'typescript';
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs')) return 'javascript';
  if (lower.endsWith('.sql')) return 'sql';
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) return 'yaml';
  if (lower.endsWith('.diff') || lower.endsWith('.patch')) return 'diff';
  return 'typescript';
}

export async function renderShikiSnippetHtml(code: string, fileOrLang: string): Promise<string> {
  const trimmed = String(code || '').slice(0, 6000);
  if (!trimmed.trim()) return '';
  try {
    const hl = await getHighlighter();
    const isLight = document.documentElement.dataset.themeMode === 'light';
    const lang = fileOrLang.includes('.') || fileOrLang.includes('/')
      ? inferLanguageFromPath(fileOrLang)
      : fileOrLang || 'typescript';
    return hl.codeToHtml(trimmed, {
      lang,
      theme: isLight ? 'github-light' : 'github-dark'
    });
  } catch {
    return `<pre class="code-block"><code>${escapeHtml(trimmed)}</code></pre>`;
  }
}

export function getCoveragePriorityMeta(f: FindingItem): { label: string; badgeClass: string; isUntested: boolean } {
  const body = String(f.body || '');
  if (body.includes('Test Coverage Priority:') || body.includes('0% execution')) {
    return { label: '0% Tested · Boosted', badgeClass: 'pill-danger', isUntested: true };
  }
  if (body.includes('Test Coverage Status:')) {
    return { label: 'Covered by Tests', badgeClass: 'pill-ok', isUntested: false };
  }
  if ((f.blast_radius?.affected_tests?.length ?? 0) === 0 && (f.severity === 'critical' || f.severity === 'high')) {
    return { label: 'No Direct Test Link', badgeClass: 'pill-warn', isUntested: true };
  }
  return { label: `${f.blast_radius?.affected_tests?.length ?? 0} test link(s)`, badgeClass: 'pill-muted', isUntested: false };
}

export async function proveExploitForFindingUi(findingId: string, btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      ok?: boolean;
      error?: string;
      proof?: {
        stateBefore: string;
        stateAfter: string;
        transition: string;
        provenBlocked: boolean;
        coveragePriorityHint?: string;
        diffPatch?: string;
      };
    }>(`/api/findings/${encodeURIComponent(findingId)}/prove-exploit`, {
      method: 'POST',
      body: JSON.stringify({})
    });
    if (res.error || !res.proof) {
      showToast('warn', String(res.error || 'Could not compute live exploit proof.'));
      return;
    }
    const p = res.proof;
    const host = document.getElementById(`ctx-${findingId}`);
    if (host) {
      const snippetHtml = p.diffPatch ? await renderShikiSnippetHtml(p.diffPatch, 'diff') : '';
      host.innerHTML = `
        <div class="card" style="margin-top:6px;border-color:${p.provenBlocked ? 'var(--ok)' : 'var(--warn)'}">
          <div class="finding-top">
            <strong>Live Exploit Proof: ${escapeHtml(p.transition || `${p.stateBefore} -> ${p.stateAfter}`)}</strong>
            <span class="pill ${p.provenBlocked ? 'pill-ok' : 'pill-warn'}">${p.provenBlocked ? 'EXPLOIT BLOCKED' : escapeHtml(p.stateAfter)}</span>
          </div>
          ${p.coveragePriorityHint ? `<div class="muted" style="font-size:11px;margin-top:4px">${escapeHtml(p.coveragePriorityHint)}</div>` : ''}
          ${snippetHtml ? `<div class="shiki-snippet-wrap" style="margin-top:6px">${snippetHtml}</div>` : ''}
        </div>`;
    }
    showToast(p.provenBlocked ? 'ok' : 'info', `Exploit Verification: ${p.transition}`);
  });
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

const findingsTableFeatures = tableFeatures({
  coreReactivityFeature: renderPhaseReactivity({ createAtom, batch }),
  columnFilteringFeature,
  globalFilteringFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  filterFns: { includesString: filterFn_includesString },
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic }
});

const columnHelper = createColumnHelper<typeof findingsTableFeatures, FindingItem>();

interface FindingsTableState {
  sorting: SortingState;
  globalFilter: string;
}

const tableUiState: FindingsTableState = {
  sorting: [{ id: 'riskScore', desc: true }],
  globalFilter: ''
};

export function setFindingsTableSort(colId: string): void {
  const existing = tableUiState.sorting.find((s) => s.id === colId);
  if (existing) {
    tableUiState.sorting = [{ id: colId, desc: !existing.desc }];
  } else {
    tableUiState.sorting = [{ id: colId, desc: colId === 'severityRank' || colId === 'riskScore' }];
  }
  const container = document.getElementById('findingsTableView');
  if (container && !container.classList.contains('hidden')) {
    renderFindingsTableView(lastRenderedFindings, container);
  }
}

export function setFindingsTableFilter(query: string): void {
  tableUiState.globalFilter = query;
  const container = document.getElementById('findingsTableView');
  if (container && !container.classList.contains('hidden')) {
    renderFindingsTableView(lastRenderedFindings, container);
  }
}

let lastRenderedFindings: FindingItem[] = [];

export function renderFindingsTableView(findings: FindingItem[], container: HTMLElement): void {
  lastRenderedFindings = findings;
  const columns = columnHelper.columns([
    columnHelper.accessor((r) => SEVERITY_RANK[r.severity] ?? 0, {
      id: 'severityRank',
      header: 'Severity',
      sortFn: 'basic'
    }),
    columnHelper.accessor((r) => `${r.title} ${r.rule_id || ''} ${r.cveId || ''}`.trim(), {
      id: 'title',
      header: 'Finding & Rule',
      sortFn: 'alphanumeric'
    }),
    columnHelper.accessor('file', {
      id: 'file',
      header: 'Location',
      sortFn: 'alphanumeric'
    }),
    columnHelper.accessor((r) => getCoveragePriorityMeta(r).label, {
      id: 'coverage',
      header: 'Coverage Priority',
      sortFn: 'alphanumeric'
    }),
    columnHelper.accessor((r) => r.blast_radius?.risk_score ?? 0, {
      id: 'riskScore',
      header: 'Impact Risk',
      sortFn: 'basic'
    }),
    columnHelper.accessor('status', {
      id: 'status',
      header: 'Status',
      sortFn: 'alphanumeric'
    })
  ]);

  const table = constructTable<typeof findingsTableFeatures, FindingItem>({
    features: findingsTableFeatures,
    data: findings,
    columns,
    initialState: {
      sorting: tableUiState.sorting,
      globalFilter: tableUiState.globalFilter
    }
  });

  const rows = table.getRowModel().rows;
  const sortArrow = (id: string) => {
    const active = tableUiState.sorting.find((s) => s.id === id);
    if (!active) return '⇅';
    return active.desc ? '↓' : '↑';
  };

  let countEl = container.querySelector('#findingsTableRowCount') as HTMLElement | null;
  let scrollHost = container.querySelector('.findings-table-scroll') as HTMLElement | null;
  if (!countEl || !scrollHost) {
    container.innerHTML = `
      <div class="findings-table-bar row-gap" style="justify-content:space-between;margin-bottom:8px">
        <div class="row-gap">
          <span class="pill pill-accent">@tanstack/table-core</span>
          <span id="findingsTableRowCount" class="muted mono" style="font-size:11px"></span>
        </div>
        <input type="search" id="findingsTableFilterInput" value="${escapeHtml(tableUiState.globalFilter)}"
          placeholder="Filter table rows by rule, file, CVE..." style="min-width:240px"
          oninput="setFindingsTableFilter(this.value)" />
      </div>
      <div class="findings-table-scroll"></div>`;
    countEl = container.querySelector('#findingsTableRowCount') as HTMLElement | null;
    scrollHost = container.querySelector('.findings-table-scroll') as HTMLElement | null;
  }
  if (countEl) countEl.textContent = `${rows.length} of ${findings.length} row(s)`;
  if (!scrollHost) return;

  scrollHost.innerHTML = `
      <table class="cp-data-table" aria-label="Findings Table">
        <thead>
          <tr>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('severityRank')">Severity ${sortArrow('severityRank')}</button></th>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('title')">Finding / Rule ${sortArrow('title')}</button></th>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('file')">Location ${sortArrow('file')}</button></th>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('coverage')">Coverage ${sortArrow('coverage')}</button></th>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('riskScore')">Risk ${sortArrow('riskScore')}</button></th>
            <th><button type="button" class="th-sort-btn" onclick="setFindingsTableSort('status')">Status ${sortArrow('status')}</button></th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${
            rows.length === 0
              ? '<tr><td colspan="7" class="muted" style="text-align:center;padding:18px">No matching findings in table filter.</td></tr>'
              : rows
                  .slice(0, 250)
                  .map((row) => {
                    const f = row.original;
                    const cov = getCoveragePriorityMeta(f);
                    const sevCls =
                      f.severity === 'critical'
                        ? 'pill-danger'
                        : f.severity === 'high'
                          ? 'pill-warn'
                          : f.severity === 'medium'
                            ? 'pill-info'
                            : 'pill-muted';
                    return `
                      <tr>
                        <td><span class="pill ${sevCls}">${escapeHtml(f.severity.toUpperCase())}</span></td>
                        <td>
                          <div><strong>${escapeHtml(f.title)}</strong></div>
                          <div class="muted mono" style="font-size:10.5px">${escapeHtml(f.rule_id || f.source)} · ${Math.round(f.confidence * 100)}% conf</div>
                        </td>
                        <td class="mono" style="font-size:11px">${escapeHtml(f.file)}:${f.line_start}</td>
                        <td><span class="pill ${cov.badgeClass}">${escapeHtml(cov.label)}</span></td>
                        <td class="mono">${f.blast_radius?.risk_score ?? 0}/100</td>
                        <td><span class="pill pill-muted">${escapeHtml(f.status === 'verified_fixed' ? 'Verified Fixed' : f.status)}</span></td>
                        <td class="row-gap">
                          <button type="button" class="btn btn-xs btn-secondary" onclick="openSplitDiffModal('${escapeHtml(f.id)}', this)">Diff</button>
                          <button type="button" class="btn btn-xs btn-ghost" onclick="proveExploitForFindingUi('${escapeHtml(f.id)}', this)">Prove</button>
                        </td>
                      </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table>`;

  // Preserve cursor focus reference
  void state.selectedJobId;
}
