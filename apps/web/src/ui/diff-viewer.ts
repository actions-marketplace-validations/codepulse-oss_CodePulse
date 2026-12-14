import { FileDiff, parseDiffFromFile } from '@pierre/diffs';
import { api, showToast, withButtonLoading } from './api';
import { iconSvg } from './icons';
import { safePromptDialog, safeShowModal } from './modal-manager';
import { logToRunnerTerminal } from './terminal-runner';
import { escapeHtml, state, type FindingItem } from './types';

interface DiffLineEntry {
  line: number;
  text: string;
  changed?: boolean;
  highlight?: boolean;
}

interface SplitDiffResponse {
  file: string;
  vscodeUri?: string;
  cursorUri?: string;
  startLine: number;
  snippetStartLine?: number;
  snippetEndLine?: number;
  monacoOriginalSnippet?: string;
  monacoModifiedSnippet?: string;
  highlightStart: number;
  highlightEnd: number;
  beforeLines: DiffLineEntry[];
  afterLines: DiffLineEntry[];
  patchSuggestion: string | null;
  archeology?: { commitSha: string; ageDays: number; author: string; summary: string } | null;
  finding?: FindingItem;
}

const CODEPULSE_TO_SHIKI_THEME: Record<string, string> = {
  obsidian: 'github-dark',
  slate: 'nord',
  nord: 'nord',
  tokyo: 'tokyo-night',
  emerald: 'vitesse-dark',
  rose: 'rose-pine',
  dracula: 'dracula',
  amber: 'monokai',
  light: 'github-light',
  paper: 'vitesse-light',
  pink: 'rose-pine',
  blush: 'github-light',
  catppuccin: 'catppuccin-mocha',
  gruvbox: 'gruvbox-dark-medium',
  synthwave: 'synthwave-84',
  ocean: 'one-dark-pro',
  forest: 'everforest-dark',
  crimson: 'red',
  solarized: 'solarized-light',
  contrast: 'github-dark-high-contrast'
};

function highlightCodeHtml(raw: string): string {
  let html = escapeHtml(raw);
  html = html.replace(/(\/\/.*$|#.*$)/g, '<span class="tok-comment">$1</span>');
  html = html.replace(/(&#39;[^&#]*&#39;|&quot;[^&]*&quot;)/g, '<span class="tok-str">$1</span>');
  html = html.replace(
    /\b(export|import|from|async|await|function|const|let|return|if|else|try|catch|throw|class|def|func|SELECT|FROM|WHERE)\b/g,
    '<span class="tok-kw">$1</span>'
  );
  return html;
}

export function renderInlinePatchPreview(patchText: string, mode: string): string {
  const lines = String(patchText || '').split(/\r?\n/);
  if (mode === 'split') {
    const left: string[] = [];
    const right: string[] = [];
    lines.forEach((l, i) => {
      if (l.startsWith('-')) left.push(`<div class="diff-row diff-line-del"><span class="diff-ln">${i + 1}</span><span>${highlightCodeHtml(l)}</span></div>`);
      else if (l.startsWith('+')) right.push(`<div class="diff-row diff-line-add"><span class="diff-ln">${i + 1}</span><span>${highlightCodeHtml(l)}</span></div>`);
      else {
        const row = `<div class="diff-row"><span class="diff-ln">${i + 1}</span><span>${highlightCodeHtml(l)}</span></div>`;
        left.push(row);
        right.push(row);
      }
    });
    return `<div class="diff-panel diff-split-grid"><div class="diff-col">${left.join('')}</div><div class="diff-col">${right.join('')}</div></div>`;
  }
  return `<div class="diff-panel">${lines
    .map((l, i) => {
      const cls = l.startsWith('+') ? 'diff-line-add' : l.startsWith('-') ? 'diff-line-del' : '';
      return `<div class="diff-row ${cls}"><span class="diff-ln">${i + 1}</span><span>${highlightCodeHtml(l)}</span></div>`;
    })
    .join('')}</div>`;
}

let currentDiffPayload: SplitDiffResponse | null = null;
let diffModalMode: 'split' | 'unified' | 'autofix' | 'monaco' = 'split';
let collapseCleanLines = false;
let hunkCategoryFilter: 'all' | 'security' | 'refactor' = 'all';
let activeMonacoEditor: { getModifiedValue: () => string; dispose: () => void } | null = null;
let activeDiffWidget: FileDiff | null = null;
let selectedHunkIndices: Set<number> | null = null;

function parseClientSearchReplace(text: string): Array<{ index: number; search: string; replace: string }> {
  const blocks: Array<{ index: number; search: string; replace: string }> = [];
  const re = /<<<<<<<\s*SEARCH\r?\n([\s\S]*?)\r?\n=======\r?\n([\s\S]*?)\r?\n>>>>>>>\s*REPLACE/g;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text)) !== null) {
    blocks.push({ index: i++, search: m[1]!, replace: m[2]! });
  }
  return blocks;
}

async function ensureMonacoScriptLoaded(): Promise<void> {
  if (!document.getElementById('codepulseMonacoCss')) {
    const link = document.createElement('link');
    link.id = 'codepulseMonacoCss';
    link.rel = 'stylesheet';
    link.href = '/dist/monaco-diff.bundle.css';
    document.head.appendChild(link);
  }
  const g = globalThis as unknown as { CodePulseMonacoDiff?: unknown };
  if (g.CodePulseMonacoDiff) return;
  await new Promise<void>((resolve, reject) => {
    const s = document.createElement('script');
    s.src = '/dist/monaco-diff.bundle.js';
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('Failed to load offline Monaco Diff Editor bundle'));
    document.head.appendChild(s);
  });
}

export function disposeSplitDiffWidgets(): void {
  activeMonacoEditor?.dispose();
  activeMonacoEditor = null;
  activeDiffWidget?.cleanUp();
  activeDiffWidget = null;
}

function getDiffReadingComfort() {
  const fontSize = Number((document.getElementById('settingsDiffFontSize') as HTMLInputElement | null)?.value || '13') || 13;
  const tabSize = Number((document.getElementById('settingsDiffTabSize') as HTMLSelectElement | null)?.value || '2') || 2;
  const wordWrap = Boolean((document.getElementById('settingsDiffWordWrap') as HTMLInputElement | null)?.checked);
  const contextLines = Math.max(
    1,
    Math.min(20, Number((document.getElementById('settingsDiffContextLines') as HTMLInputElement | null)?.value || '4') || 4)
  );
  const defaultModeRaw = (document.getElementById('settingsDiffDefaultMode') as HTMLSelectElement | null)?.value;
  const defaultMode: 'split' | 'unified' = defaultModeRaw === 'unified' ? 'unified' : 'split';
  return { fontSize, tabSize, wordWrap, contextLines, defaultMode };
}

function mountPierreDiffWidget(host: HTMLElement, file: string, beforeText: string, afterText: string, viewType: 'split' | 'unified'): void {
  try {
    activeDiffWidget?.cleanUp();
    const prefs = getDiffReadingComfort();
    const shikiTheme = CODEPULSE_TO_SHIKI_THEME[state.theme] || 'github-dark';
    const isLight = ['light', 'paper', 'blush', 'solarized'].includes(state.theme);
    host.style.setProperty('--diffs-font-size', `${prefs.fontSize}px`);
    host.style.setProperty('--diffs-tab-size', String(prefs.tabSize));
    const diffMeta = parseDiffFromFile({ name: file, contents: beforeText }, { name: file, contents: afterText });
    const instance = new FileDiff({
      diffStyle: viewType === 'unified' ? 'unified' : 'split',
      theme: shikiTheme as never,
      themeType: isLight ? 'light' : 'dark',
      overflow: prefs.wordWrap ? 'wrap' : 'scroll',
      disableFileHeader: true,
      unsafeCSS: `:host { --diffs-font-size: ${prefs.fontSize}px; font-size: ${prefs.fontSize}px; tab-size: ${prefs.tabSize}; }`
    });
    activeDiffWidget = instance;
    instance.render({
      fileDiff: diffMeta,
      containerWrapper: host
    });
  } catch {
    host.textContent = '';
  }
}

function renderDiffBody(): void {
  const container = document.getElementById('splitDiffBody');
  if (!container || !currentDiffPayload) return;
  const d = currentDiffPayload;

  activeMonacoEditor?.dispose();
  activeMonacoEditor = null;

  if (diffModalMode === 'monaco') {
    const snippetStart = d.snippetStartLine ?? d.startLine ?? 1;
    const snippetEnd = d.snippetEndLine ?? (snippetStart + Math.max(0, d.afterLines.length - 1));
    const origText =
      typeof d.monacoOriginalSnippet === 'string'
        ? d.monacoOriginalSnippet
        : d.afterLines.map((l) => l.text).join('\n');
    const modText =
      typeof d.monacoModifiedSnippet === 'string' && d.monacoModifiedSnippet.length > 0
        ? d.monacoModifiedSnippet
        : origText;
    container.innerHTML = `
      <div class="card-header" style="margin-bottom:8px">
        <span class="pill pill-accent">${iconSvg('code', 13)} Live Manual Patch Refinement (Lines ${snippetStart}–${snippetEnd} · Monaco Offline)</span>
        <button type="button" id="applyMonacoPatchBtn" class="btn btn-sm btn-primary">${iconSvg('check', 13)} Apply Edited Patch to Worktree</button>
      </div>
      <div id="monacoDiffHost" class="monaco-diff-host"><div class="muted" style="padding:14px">Loading offline Monaco Diff Editor...</div></div>`;

    const host = document.getElementById('monacoDiffHost');
    if (host) {
      void ensureMonacoScriptLoaded()
        .then(() => {
          const g = globalThis as unknown as {
            CodePulseMonacoDiff?: {
              mount: (
                el: HTMLElement,
                o: {
                  original: string;
                  modified: string;
                  language?: string;
                  theme?: string;
                  fontSize?: number;
                  tabSize?: number;
                  wordWrap?: boolean;
                  renderSideBySide?: boolean;
                  marker?: { line: number; endLine?: number; severity?: string; message: string };
                }
              ) => { getModifiedValue: () => string; dispose: () => void };
            };
          };
          if (g.CodePulseMonacoDiff) {
            const prefs = getDiffReadingComfort();
            activeMonacoEditor = g.CodePulseMonacoDiff.mount(host, {
              original: origText,
              modified: modText,
              language: d.file,
              theme: state.theme,
              fontSize: prefs.fontSize,
              tabSize: prefs.tabSize,
              wordWrap: prefs.wordWrap,
              renderSideBySide: prefs.defaultMode !== 'unified',
              ...(d.finding
                ? {
                    marker: {
                      line: Math.max(1, d.highlightStart - Math.max(1, snippetStart) + 1),
                      severity: d.finding.severity,
                      message: `[${d.finding.severity.toUpperCase()}] ${d.finding.title}`
                    }
                  }
                : {})
            });
          }
        })
        .catch((err: Error) => {
          host.innerHTML = `<div class="muted" style="padding:12px">${escapeHtml(err.message)}</div>`;
        });
    }

    const applyBtn = document.getElementById('applyMonacoPatchBtn') as HTMLButtonElement | null;
    if (applyBtn && d.finding) {
      applyBtn.onclick = async () => {
        const edited = activeMonacoEditor?.getModifiedValue();
        if (edited === undefined || !d.finding) return;
        await withButtonLoading(applyBtn, async () => {
          const res = await api<{ attempt?: { branchName?: string; checksOutput?: string; checksPassed?: boolean }; snapshotId?: string; error?: string }>(
            `/api/findings/${encodeURIComponent(d.finding!.id)}/autofix`,
            {
              method: 'POST',
              body: JSON.stringify({
                optIn: true,
                manualPatchedContent: edited,
                snippetStartLine: snippetStart,
                snippetEndLine: snippetEnd
              })
            }
          );
          if (res.error) return showToast('err', res.error);
          if (res.attempt?.checksOutput) {
            logToRunnerTerminal(`Worktree Auto-Fix (${res.attempt.branchName})`, res.attempt.checksOutput, !res.attempt.checksPassed);
          }
          showToast(
            'ok',
            `Manual patch staged in ${res.attempt?.branchName || 'worktree'}.`,
            6500,
            res.snapshotId && state.selectedRepoId
              ? {
                  label: 'Undo Snapshot',
                  onClick: async () => {
                    const undo = await api<{ restoredFile?: string }>('/api/autofix/undo', {
                      method: 'POST',
                      body: JSON.stringify({ repoId: state.selectedRepoId, snapshotId: res.snapshotId })
                    });
                    showToast('info', `Restored snapshot for ${undo.restoredFile || d.file}.`);
                  }
                }
              : undefined
          );
        });
      };
    }
    return;
  }

  if (diffModalMode === 'autofix') {
    if (!d.patchSuggestion) {
      container.innerHTML =
        '<div class="card muted">No automated patch proposal generated for this finding yet — click Apply to Worktree or switch to Manual Edit (Monaco) to author one directly.</div>';
      return;
    }
    const srBlocks = parseClientSearchReplace(d.patchSuggestion);
    if (srBlocks.length > 0) {
      if (!selectedHunkIndices) {
        selectedHunkIndices = new Set(srBlocks.map((b) => b.index));
      }
      const classifyHunk = (b: { search: string; replace: string }): 'security' | 'refactor' => {
        const joined = `${b.search}\n${b.replace}`;
        if (/(?:verify|sanitize|escape|textContent|execFile|param|\$\d|structuredClone|auth|token|timingSafeEqual)/i.test(joined)) {
          return 'security';
        }
        return 'refactor';
      };
      const tagged = srBlocks.map((b) => ({ ...b, kind: classifyHunk(b) }));
      const visibleHunks = tagged.filter((b) => hunkCategoryFilter === 'all' || b.kind === hunkCategoryFilter);
      const hunksHtml = visibleHunks
        .map(
          (b) => `
          <div class="card" style="margin-bottom:8px">
            <label class="finding-top" style="margin-bottom:6px;cursor:pointer">
              <span class="row-gap">
                <span class="mono">Hunk #${b.index + 1} (SEARCH / REPLACE)</span>
                <span class="pill ${b.kind === 'security' ? 'pill-danger' : 'pill-accent'}">${b.kind === 'security' ? 'Security Fix' : 'Refactor'}</span>
              </span>
              <input type="checkbox" ${selectedHunkIndices?.has(b.index) ? 'checked' : ''} onchange="toggleAutofixHunk(${b.index}, this.checked)" />
            </label>
            ${renderInlinePatchPreview(
              `${b.search.split('\n').map((l) => `- ${l}`).join('\n')}\n${b.replace.split('\n').map((l) => `+ ${l}`).join('\n')}`,
              'split'
            )}
          </div>`
        )
        .join('');
      container.innerHTML = `
        <div class="card-header" style="margin-bottom:6px">
          <span class="pill pill-accent">Proposed Auto-Fix Patch Preview (Side-by-Side · Selective Hunks)</span>
          <div class="row-gap">
            <button type="button" class="btn btn-xs ${hunkCategoryFilter === 'all' ? 'btn-primary' : 'btn-ghost'}" onclick="setHunkCategoryFilter('all')">All (${tagged.length})</button>
            <button type="button" class="btn btn-xs ${hunkCategoryFilter === 'security' ? 'btn-primary' : 'btn-ghost'}" onclick="setHunkCategoryFilter('security')">Security Fix</button>
            <button type="button" class="btn btn-xs ${hunkCategoryFilter === 'refactor' ? 'btn-primary' : 'btn-ghost'}" onclick="setHunkCategoryFilter('refactor')">Refactor</button>
            <button type="button" class="btn btn-sm btn-primary" onclick="applySelectedHunksToWorktree(this)">Apply Selected Hunks</button>
          </div>
        </div>
        ${hunksHtml || '<div class="muted card">No hunks match selected category filter.</div>'}`;
      return;
    }

    container.innerHTML = `
      <div class="card-header" style="margin-bottom:6px">
        <span class="pill pill-accent">Proposed Auto-Fix Patch Preview (Side-by-Side)</span>
      </div>
      ${renderInlinePatchPreview(d.patchSuggestion, 'split')}`;
    return;
  }

  const prefs = getDiffReadingComfort();
  const filterFn = (entry: DiffLineEntry) => {
    if (!collapseCleanLines) return true;
    return Math.abs(entry.line - d.highlightStart) <= prefs.contextLines || entry.highlight || entry.changed;
  };

  if (diffModalMode === 'unified') {
    const rows = d.afterLines.filter(filterFn).map((l) => {
      const cls = l.highlight ? 'diff-line-hl' : l.changed ? 'diff-line-add' : '';
      const pin =
        l.line === d.highlightStart && d.finding
          ? `<div class="diff-inline-pin"><span><strong>${escapeHtml(d.finding.severity.toUpperCase())}</strong> · ${escapeHtml(d.finding.title)}</span><span class="muted">${escapeHtml(d.finding.recommendation)}</span></div>`
          : '';
      return `<div class="diff-row ${cls}"><span class="diff-ln">${l.line}</span><span>${highlightCodeHtml(l.text)}</span></div>${pin}`;
    });
    container.innerHTML = `<div class="diff-panel">${rows.join('') || '<div class="muted" style="padding:12px">Source lines unavailable.</div>'}</div><div id="pierreDiffHost" style="margin-top:10px"></div>`;
    const pierreHost = document.getElementById('pierreDiffHost');
    if (pierreHost && (d.beforeLines.length > 0 || d.afterLines.length > 0)) {
      mountPierreDiffWidget(
        pierreHost,
        d.file,
        d.beforeLines.map((l) => l.text).join('\n'),
        d.afterLines.map((l) => l.text).join('\n'),
        'unified'
      );
    }
    return;
  }

  const leftRows = d.beforeLines.filter(filterFn).map((l) => {
    const cls = l.changed ? 'diff-line-del' : '';
    return `<div class="diff-row ${cls}"><span class="diff-ln">${l.line}</span><span>${highlightCodeHtml(l.text)}</span></div>`;
  });
  const rightRows = d.afterLines.filter(filterFn).map((l) => {
    const cls = l.highlight ? 'diff-line-hl' : l.changed ? 'diff-line-add' : '';
    const pin =
      l.line === d.highlightStart && d.finding
        ? `<div class="diff-inline-pin"><span><strong>${escapeHtml(d.finding.severity.toUpperCase())}</strong> · ${escapeHtml(d.finding.title)}</span><span class="muted">${escapeHtml(d.finding.recommendation)}</span></div>`
        : '';
    return `<div class="diff-row ${cls}"><span class="diff-ln">${l.line}</span><span>${highlightCodeHtml(l.text)}</span></div>${pin}`;
  });

  container.innerHTML = `
    <div class="diff-panel diff-split-grid">
      <div class="diff-col">
        <div class="diff-col-hdr">Before (HEAD / Base)</div>
        ${leftRows.join('') || '<div class="muted" style="padding:10px">No base lines</div>'}
      </div>
      <div class="diff-col">
        <div class="diff-col-hdr">After (Working Tree / PR)</div>
        ${rightRows.join('') || '<div class="muted" style="padding:10px">No working lines</div>'}
      </div>
    </div>
    <div id="pierreDiffHost" style="margin-top:10px"></div>`;

  const pierreHost = document.getElementById('pierreDiffHost');
  if (pierreHost && (d.beforeLines.length > 0 || d.afterLines.length > 0)) {
    mountPierreDiffWidget(
      pierreHost,
      d.file,
      d.beforeLines.map((l) => l.text).join('\n'),
      d.afterLines.map((l) => l.text).join('\n'),
      'split'
    );
  }
}

export function setHunkCategoryFilter(cat: 'all' | 'security' | 'refactor'): void {
  hunkCategoryFilter = cat;
  renderDiffBody();
}

export function toggleAutofixHunk(index: number, checked: boolean): void {
  if (!selectedHunkIndices) selectedHunkIndices = new Set();
  if (checked) selectedHunkIndices.add(index);
  else selectedHunkIndices.delete(index);
}

export async function applySelectedHunksToWorktree(btnEl?: HTMLElement | null): Promise<void> {
  if (!currentDiffPayload?.finding) return;
  const fid = currentDiffPayload.finding.id;
  const indices = selectedHunkIndices ? Array.from(selectedHunkIndices) : undefined;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ attempt?: { branchName?: string; checksOutput?: string; checksPassed?: boolean }; snapshotId?: string; error?: string }>(
      `/api/findings/${encodeURIComponent(fid)}/autofix`,
      { method: 'POST', body: JSON.stringify({ optIn: true, selectedHunkIndices: indices }) }
    );
    if (res.error) return showToast('err', res.error);
    if (res.attempt?.checksOutput) {
      logToRunnerTerminal(`Selective Auto-Fix (${res.attempt.branchName})`, res.attempt.checksOutput, !res.attempt.checksPassed);
    }
    showToast('ok', `Applied ${indices?.length ?? 'all'} hunk(s) in ${res.attempt?.branchName || 'worktree'}.`);
  });
}

export function setSplitDiffMode(mode: 'split' | 'unified' | 'autofix' | 'monaco'): void {
  diffModalMode = mode;
  document.querySelectorAll('#splitDiffModal .diff-mode-tab').forEach((btn) => {
    btn.classList.toggle('active', (btn as HTMLElement).dataset.diffmode === mode);
  });
  renderDiffBody();
}

export function toggleCollapseCleanLines(): void {
  collapseCleanLines = !collapseCleanLines;
  renderDiffBody();
}

export async function openSplitDiffModal(findingId: string): Promise<void> {
  const modal = document.getElementById('splitDiffModal') as HTMLDialogElement | null;
  const body = document.getElementById('splitDiffBody');
  const titleEl = document.getElementById('splitDiffTitle');
  const ideEl = document.getElementById('splitDiffIdeLinks');
  const proofEl = document.getElementById('splitDiffProofSlot');
  if (!modal || !body) return;

  selectedHunkIndices = null;
  diffModalMode = 'split';
  if (!(modal as unknown as { _cpCloseHooked?: boolean })._cpCloseHooked) {
    (modal as unknown as { _cpCloseHooked?: boolean })._cpCloseHooked = true;
    modal.addEventListener('close', () => {
      disposeSplitDiffWidgets();
    });
  }
  if (titleEl) titleEl.textContent = 'Loading Diff...';
  body.innerHTML = '<div class="muted" style="padding:16px">Loading HEAD vs Working Tree diff...</div>';
  safeShowModal(modal);

  const data = await api<SplitDiffResponse & { error?: string }>(`/api/findings/${encodeURIComponent(findingId)}/diff`);
  if (data.error) {
    body.innerHTML = `<div class="muted" style="padding:16px">${escapeHtml(data.error)}</div>`;
    return;
  }

  currentDiffPayload = data;
  if (titleEl) {
    titleEl.textContent = `${data.file}:${data.highlightStart}${data.finding?.rule_id ? ` · ${data.finding.rule_id}` : ''}`;
  }

  if (ideEl) {
    const archHtml = data.archeology
      ? `<span class="pill pill-muted mono" title="${escapeHtml(data.archeology.summary)}">Introduced ${data.archeology.ageDays}d ago · ${escapeHtml(data.archeology.commitSha)} · ${escapeHtml(data.archeology.author)}</span>`
      : '';
    ideEl.innerHTML = `
      ${data.vscodeUri ? `<a class="btn btn-xs btn-secondary" href="${escapeHtml(data.vscodeUri)}">Open in VS Code</a>` : ''}
      ${data.cursorUri ? `<a class="btn btn-xs btn-secondary" href="${escapeHtml(data.cursorUri)}">Open in Cursor</a>` : ''}
      ${archHtml}
      <button type="button" class="btn btn-xs btn-primary" onclick="revalidateFromDiff('${escapeHtml(findingId)}', this)">Revalidate Fix</button>
      <button type="button" id="splitDiffExplainBtn" class="btn btn-xs btn-secondary" onclick="explainSimpleFromDiff('${escapeHtml(findingId)}', this)">? Explain Simply</button>
      <button type="button" class="btn btn-xs btn-ghost" onclick="suppressToBaseline('${escapeHtml(findingId)}', this)">Suppress to Team Baseline</button>
    `;
  }

  if (proofEl) {
    const f = data.finding;
    const callChain =
      f?.call_path && f.call_path.length > 0
        ? `<div class="mono" style="font-size:11px;margin-top:4px"><strong>Call Path:</strong> ${f.call_path.map((c) => escapeHtml(c)).join(' → ')}</div>`
        : '';
    const dataBadge =
      f && (f as unknown as { data_class?: string }).data_class && (f as unknown as { data_class?: string }).data_class !== 'INTERNAL'
        ? `<span class="pill pill-warn" style="margin-inline-start:6px">${escapeHtml(String((f as unknown as { data_class?: string }).data_class))} Data Flow</span>`
        : '';
    proofEl.innerHTML = f
      ? `<div class="card" style="padding:8px 10px;margin-bottom:8px">
          <div class="row-gap"><strong>${escapeHtml(f.title)}</strong>${f.reachability ? `<span class="pill pill-accent">${escapeHtml(f.reachability)}</span>` : ''}${dataBadge}</div>
          ${callChain}
          <div id="splitDiffExplainSlot" class="form-stack" style="margin-top:8px"></div>
        </div>`
      : '';
  }

  setSplitDiffMode(getDiffReadingComfort().defaultMode);
}

export async function explainSimpleFromDiff(findingId: string, btnEl?: HTMLElement | null): Promise<void> {
  const slot = document.getElementById('splitDiffExplainSlot');
  if (!slot) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{
      lang: string;
      whatHappens: string;
      realExample: string;
      whyFixWorks: string;
      goldenRule: string;
      usedAi: boolean;
      error?: string;
    }>(`/api/findings/${encodeURIComponent(findingId)}/explain-simple`, {
      method: 'POST',
      body: JSON.stringify({ lang: state.lang })
    });
    if (res.error) return showToast('err', res.error);
    slot.innerHTML = `
      <div class="card" style="padding:10px;background:var(--surface-2)">
        <div class="finding-top" style="margin-bottom:6px">
          <strong>Explain Like I'm New (${escapeHtml(res.lang.toUpperCase())})</strong>
          <span class="pill ${res.usedAi ? 'pill-accent' : 'pill-muted'}">${res.usedAi ? 'BYOK AI' : 'Instant Local'}</span>
        </div>
        <div><strong>1. What Happens:</strong> ${escapeHtml(res.whatHappens)}</div>
        <div><strong>2. Real Impact:</strong> ${escapeHtml(res.realExample)}</div>
        <div><strong>3. Why Fix Works:</strong> ${escapeHtml(res.whyFixWorks)}</div>
        <div><strong>4. Golden Rule:</strong> <span style="color:var(--green)">${escapeHtml(res.goldenRule)}</span></div>
      </div>`;
  });
}

export async function revalidateFromDiff(findingId: string, btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ verifiedFixedIds?: string[]; stillOpenIds?: string[] }>('/api/revalidate', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId, baseScanId: state.selectedJobId, findingIds: [findingId] })
    });
    showToast(
      res.verifiedFixedIds?.includes(findingId) ? 'ok' : 'info',
      res.verifiedFixedIds?.includes(findingId) ? 'Confirmed fixed (verified_fixed).' : 'Still detected in working tree.'
    );
  });
}

export async function suppressToBaseline(findingId: string, btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) return;
  const reason = await safePromptDialog('Team Baseline suppression rationale (audit trail):', 'Mitigated upstream / accepted risk', {
    title: 'Suppress to Team Baseline',
    confirmText: 'Save Suppression'
  });
  if (!reason) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ error?: string }>(`/api/baseline/${encodeURIComponent(state.selectedRepoId!)}/suppress`, {
      method: 'POST',
      body: JSON.stringify({ findingId, reason })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'Added signed entry to .codepulse/baseline.json.');
  });
}

export async function toggleSplitDiffBehavioralSummary(btnEl?: HTMLElement | null): Promise<void> {
  const slot = document.getElementById('splitDiffBehavioralSlot');
  if (!slot) return;
  if (!slot.classList.contains('hidden') && slot.innerHTML.trim()) {
    slot.classList.add('hidden');
    return;
  }
  await withButtonLoading(btnEl, async () => {
    const res = await api<{
      summary: string;
      riskLevel: string;
      bullets: string[];
      error?: string;
    }>('/api/diff/behavioral', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId || undefined })
    }).catch((err) => ({ summary: String(err), riskLevel: 'low', bullets: [] as string[], error: String(err) }));
    slot.classList.remove('hidden');
    const pillCls = res.riskLevel === 'high' ? 'pill-danger' : res.riskLevel === 'medium' ? 'pill-warn' : 'pill-ok';
    slot.innerHTML = `
      <div class="card" style="padding:8px 12px;margin-bottom:6px;background:var(--surface-2)">
        <div class="row-gap" style="justify-content:space-between">
          <strong>Behavioral Diff Summary</strong>
          <span class="pill ${pillCls}">${escapeHtml(String(res.riskLevel || 'low').toUpperCase())} RISK</span>
        </div>
        <div class="muted" style="font-size:12px;margin-top:4px">${escapeHtml(res.summary || 'No behavioral shifts detected.')}</div>
        ${res.bullets?.length ? `<ul style="margin:4px 0 0 16px;font-size:11.5px">${res.bullets.slice(0, 6).map((b) => `<li>${escapeHtml(b)}</li>`).join('')}</ul>` : ''}
      </div>`;
  });
}
