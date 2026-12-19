import uFuzzy from '@leeoniya/ufuzzy';
import { api, openExternalDoc, showToast, streamChatSse, subscribeJobSse, withButtonLoading } from './api';
import { closeFloatingDropdown, openFloatingDropdown } from './components/dropdown-portal';
import { bindFlightRecorderViewerUi, installFrontendFlightHooks, stopFlightRecorderStream } from './flight-recorder-client';
import { renderMarkdownAstSafeHtml } from './markdown-renderer';
import { initGlobalOverlayDismissHandlers, safeConfirmDialog, safePromptDialog, safeShowModal } from './modal-manager';
import { generateRepoAvatarSvgUri, restoreSavedOklchTheme } from './theme-oklch';
import {
  animateSurfaceEntrance,
  attachMermaidInteractiveControls,
  celebrateGreenPassUi,
  copyElementAsPngUi,
  initSafeAutoAnimateLists,
  panzoomBoxAction,
  toggleAmbientParticlesUi,
  toggleRoughSketchOnDiagram
} from './ux-enhancements';
import { initCustomSelects, syncCustomSelectFace } from './custom-select';
import { initHoverTooltips } from './tooltip';
import {
  exportBlastGraph,
  inspectGraphNode,
  loadGraph,
  renderGraphSvg,
  resetGraphZoom,
  runAffectedTestsUi,
  setGraphEdgeFilter,
  setGraphViewMode,
  simulateGraphImpact,
  zoomGraph
} from './blast-simulator';
import {
  applySelectedHunksToWorktree,
  explainSimpleFromDiff,
  openSplitDiffModal,
  revalidateFromDiff,
  setHunkCategoryFilter,
  setSplitDiffMode,
  suppressToBaseline,
  toggleAutofixHunk,
  toggleCollapseCleanLines,
  toggleSplitDiffBehavioralSummary
} from './diff-viewer';
import { registerKeyboardShortcuts, renderShortcutsSettingsUi, resetAllShortcutsUi } from './keyboard';
import {
  filterCodeSeoGeoCategory,
  hydrateSeoGeoFromJob,
  inspectSavedSeoRun,
  loadSeoGeoHistoryUi,
  renderSeoVitalsStudioShell,
  runCodeSeoGeoStudioUi,
  runLiveSeoVitalsStudioUi,
  setSeoStudioSubMode,
  copySeoGeneratedSnippet,
  exportLastSeoHtmlReport
} from './seo-vitals-studio';
import {
  adjustQuickUiScale,
  applyAppearancePrefs,
  applyLang,
  applyTheme,
  clearCacheStorageUi,
  clearSettingsDirty,
  detectLocalModelsUi,
  exportWorkspaceBackupUi,
  importAirGapBundleUi,
  prewarmEmbeddingsModelUi,
  factoryResetAppUi,
  filterSettingsUi,
  getSelectedModelValue,
  loadCreditsRegistryUi,
  loadForgesRegistryUi,
  loadLegalDoc,
  loadSettings,
  openLegalReaderModal,
  loadTelemetryPreview,
  markSettingsDirty,
  onQuickAiProviderChanged,
  onSelectAiProfileInSettings,
  onSettingsZenToggleChanged,
  onSoundFxPresetSelected,
  onSoundFxUiChanged,
  pollDeviceOnce,
  populateModelDropdown,
  clearModelBrowserSearchUi,
  fetchLiveModelsForProviderUi,
  populateProviderSelectsFromCatalog,
  refreshUniversalModelCatalogUi,
  renderModelBrowserUi,
  scheduleFetchLiveModelsFromKeyInput,
  selectCatalogModelUi,
  previewSoundFxUi,
  pruneStorageUi,
  purgeScanHistoryUi,
  renderAiProfileSelectors,
  renderThemeSwatchGrid,
  resetSettingsSearchUi,
  restoreWorkspaceBackupUi,
  saveGeneralPreferences,
  setLanguage,
  setQuickUiDensity,
  setQuickUiScale,
  setTheme,
  setThemeFilter,
  stopDevicePolling,
  syncAutoReviewPrToggleBtn,
  syncPrAuthorPreviewBadges,
  syncViewMenuState,
  testForgeConnectionUi,
  testTelemetryConnectionUi,
  toggleCustomModel,
  togglePollinationsNoticeUi,
  toggleQuickReducedMotion,
  toggleQuickSoundFx,
  vacuumStorageUi
} from './settings';
import { notifyWorkspaceEvent, playSoundFx, triggerDesktopOrBrowserOutcomeFeedback } from './sound-fx';
import { startSpotlightTour, stopSpotlightTour } from './spotlight-tour';
import {
  bindTerminalPromptKeys,
  clearRunnerTerminal,
  copyRunnerTerminalLog,
  logToRunnerTerminal,
  rerunLastRunnerCommand,
  setLastRunnerCommand,
  toggleRunnerDrawer,
  toggleRunnerMinimize
} from './terminal-runner';
import {
  openPrReceiptModal,
  runSelectiveRetestUi,
  runTerminalCommandChip,
  runVerifyRuntimeUi,
  submitTerminalPrompt
} from './v320-controllers';
import {
  exportSbomFromTrendsUi,
  exportTrendsChartPng,
  loadSecurityTrends,
  removeBaselineSuppressionUi
} from './trends-dashboard';
import { THEMES_CATALOG, escapeHtml, state, t } from './types';
import { cockpitBus } from './event-bus';
import {
  proveExploitForFindingUi,
  setFindingsTableFilter,
  setFindingsTableSort
} from './components/findings-table';
import {
  applyTeamLicenseUi,
  loadEnterpriseTeamUi,
  recordTeamOverrideUi,
  testTeamAlertsUi
} from './views/enterprise-team-view';
import {
  loadPrTriageWorkspaceUi,
  reviewPendingPrNotice
} from './views/pr-triage-view';
import {
  loadRepoSchedulesUi,
  previewScheduleCronUi,
  saveRepoScheduleUi
} from './views/schedules-view';
import {
  correlateIncidentUi,
  initSecurityPolicyView,
  loadRopaPiiMapUi,
  runCrossLayerOracleUi,
  runFinOpsCicdLlmUi,
  runMigrationReplayUi,
  verifyTicketCriteriaUi
} from './views/security-policy-view';
import {
  bindAdvancedDiagnosticsUi,
  downloadDiagnosticBundleUi,
  openLogsFolderUi
} from './views/settings-advanced';
import {
  downloadSarif,
  renderLiveJobStepperBanner,
  renderSelectedJob,
  setAllFindingsExpanded,
  setFindingsLayoutMode,
  setQuickFilterChip,
  showMoreInGroup,
  syncBulkSelectionBar,
  toggleWalkthroughMode
} from './virtual-list';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const win = window as unknown as Record<string, any>;

function formatBytesCompact(bytes?: number): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return '';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

function renderUpdateState(u: Record<string, unknown> | null): void {
  if (!u) return;
  state.lastUpdateState = u;
  const menuVerEl = document.getElementById('menuCodePulseVer');
  const menuHintEl = document.getElementById('menuCheckUpdateHint');
  const banner = document.getElementById('updateBanner');
  const bannerText = document.getElementById('updateBannerText');
  const bannerActions = document.getElementById('updateBannerActions');
  const progWrap = document.getElementById('updateBannerProgressWrap');
  const progFill = document.getElementById('updateBannerProgressFill');

  const ver = String(u.currentVersion || (state as { appVersion?: string }).appVersion || '3.4.1').replace(/^v/i, '');
  const status = String(u.status || 'idle');
  const latest = String(u.latestVersion || '');
  const loopDetected = Boolean(u.loopDetected);
  const downloadedPath = String(u.downloadedFilePath || '');
  const isPortable = Boolean(u.isPortable);
  if (menuVerEl) menuVerEl.textContent = `v${ver}`;
  const whatsNewMenuBtn = document.getElementById('menuWhatsNewBtn');
  if (whatsNewMenuBtn) whatsNewMenuBtn.textContent = `What's New in v${ver}`;
  if (menuHintEl) {
    menuHintEl.textContent =
      status === 'available'
        ? `v${latest} ready`
        : status === 'downloading'
          ? `${Number(u.downloadPercent ?? 0)}%`
          : status === 'downloaded'
            ? `Restart v${latest}`
            : '';
  }

  if (!banner || !bannerText || !bannerActions) return;
  if (progWrap) progWrap.classList.add('hidden');
  if (progFill) progFill.style.width = '0%';

  if (status === 'checking') {
    if (menuHintEl) menuHintEl.textContent = 'Checking...';
  } else if (status === 'available') {
    banner.classList.remove('hidden');
    const cleanNotes = sanitizeUpdateSummaryText(u.releaseNotes).split(/\s*Full Changelog:/i)[0]?.trim() || '';
    const summaryText = isPortable
      ? `Portable build detected — download v${latest} from GitHub Releases.`
      : (cleanNotes ? cleanNotes.slice(0, 140) : t('updAvailableText', { version: latest }));
    bannerText.innerHTML = `<span class="pill pill-accent" style="margin-inline-end:8px">v${escapeHtml(latest)} Available</span><span class="muted">${escapeHtml(summaryText)}</span>`;
    const notesHref = escapeHtml(String(u.releaseUrl || `https://github.com/codepulse-oss/CodePulse/releases/tag/v${latest}`));
    const dlBtn = u.manualDownloadOnly
      ? `<a class="btn btn-sm btn-primary" href="${notesHref}" target="_blank" rel="noreferrer">${escapeHtml(t('updBtnDownloadDmg'))}</a>`
      : `<button class="btn btn-sm btn-primary" onclick="downloadAppUpdate()">${escapeHtml(t('updBtnDownload'))}</button>`;
    const notesBtn = !u.manualDownloadOnly
      ? `<a class="btn btn-sm btn-ghost" href="${notesHref}" target="_blank" rel="noreferrer">Release Notes</a>`
      : '';
    bannerActions.innerHTML = `${dlBtn}${notesBtn}<button class="btn btn-sm btn-ghost" onclick="document.getElementById('updateBanner').classList.add('hidden')">${escapeHtml(t('updBtnSkip'))}</button>`;
  } else if (status === 'downloading') {
    const pct = Math.max(0, Math.min(100, Number(u.downloadPercent ?? 0)));
    const spd = typeof u.downloadSpeedBps === 'number' && u.downloadSpeedBps > 0 ? `${(u.downloadSpeedBps / (1024 * 1024)).toFixed(1)} MB/s` : '';
    const tx = formatBytesCompact(u.transferredBytes as number | undefined);
    const tot = formatBytesCompact(u.totalBytes as number | undefined);
    const sizeInfo = [tx && tot ? `${tx} / ${tot}` : tx, spd].filter(Boolean).join(' · ');
    banner.classList.remove('hidden');
    bannerText.innerHTML = `<strong>Downloading CodePulse v${escapeHtml(latest)} (${pct}%)</strong>${sizeInfo ? ` <span class="muted mono" style="margin-inline-start:6px">${escapeHtml(sizeInfo)}</span>` : ''}`;
    if (progWrap && progFill) {
      progWrap.classList.remove('hidden');
      progFill.style.width = `${pct}%`;
    }
    bannerActions.innerHTML = `<button class="btn btn-sm btn-ghost" onclick="cancelAppUpdate()" title="Cancel Download">&#x2715; Cancel</button>`;
  } else if (status === 'error') {
    banner.classList.remove('hidden');
    bannerText.textContent = String(u.errorMessage || `Update download for v${latest || ver} paused cleanly.`);
    const retryBtn = latest
      ? `<button class="btn btn-sm btn-primary" onclick="downloadAppUpdate()">Retry</button>`
      : `<button class="btn btn-sm btn-primary" onclick="checkUpdatesFromMenu()">Retry</button>`;
    const manualHref = escapeHtml(String(u.releaseUrl || 'https://github.com/codepulse-oss/CodePulse/releases/latest'));
    bannerActions.innerHTML = `${retryBtn}<a class="btn btn-sm btn-secondary" href="${manualHref}" target="_blank" rel="noreferrer">Download Release</a><button class="btn btn-sm btn-ghost" onclick="document.getElementById('updateBanner').classList.add('hidden')">Dismiss</button>`;
  } else if (status === 'downloaded') {
    banner.classList.remove('hidden');
    bannerText.innerHTML = loopDetected
      ? `<strong>v${escapeHtml(latest)} downloaded</strong> <span class="muted">— launch the cached installer directly to swap the binary cleanly:</span>`
      : `<strong>Please Restart &amp; Install Update v${escapeHtml(latest)}</strong> <span class="muted">— Update downloaded; clicking closes CodePulse cleanly and launches the installer.</span>`;
    if (progWrap && progFill) {
      progWrap.classList.remove('hidden');
      progFill.style.width = '100%';
    }
    const primaryAction = downloadedPath && loopDetected
      ? `<button class="btn btn-sm btn-primary" onclick="openCachedInstallerUi()">Launch Installer v${escapeHtml(latest)}</button>`
      : `<button class="btn btn-sm btn-primary" onclick="installAppUpdate()">Restart &amp; Install v${escapeHtml(latest)}</button>`;
    const secondaryAction = downloadedPath && !loopDetected
      ? `<button class="btn btn-sm btn-secondary" onclick="openCachedInstallerUi()">Run Installer Directly</button>`
      : '';
    bannerActions.innerHTML = `${primaryAction}${secondaryAction}<button class="btn btn-sm btn-ghost" onclick="document.getElementById('updateBanner').classList.add('hidden')">${escapeHtml(t('updBtnOnQuit'))}</button>`;
  } else {
    banner.classList.add('hidden');
  }
}

function sanitizeUpdateSummaryText(raw: unknown): string {
  const input = String(raw || '');
  let plain = input;
  if (typeof DOMParser !== 'undefined') {
    try {
      const doc = new DOMParser().parseFromString(input, 'text/html');
      doc.querySelectorAll('script, style').forEach((el) => el.remove());
      plain = doc.body?.textContent ?? '';
    } catch {
      plain = '';
    }
  } else {
    plain = input.replace(/[<>&]/g, ' ');
  }
  return plain
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^#{1,6}\s*/gm, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function compareSemverClient(a: string, b: string): number {
  const pa = a.replace(/^v/i, '').split(/[-+]/)[0]!.split('.').map((n) => Number(n) || 0);
  const pb = b.replace(/^v/i, '').split(/[-+]/)[0]!.split('.').map((n) => Number(n) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

win.openWhatsNewModal = () => {
  const curVer = String((state as { appVersion?: string }).appVersion || '3.4.1').replace(/^v/i, '');
  const badge = document.getElementById('whatsNewBadge');
  const span = document.getElementById('whatsNewVerSpan');
  if (badge) badge.textContent = `Just Updated · v${curVer}`;
  if (span) span.textContent = `v${curVer}`;
  safeShowModal('whatsNewModal');
};

win.dismissWhatsNewModal = async () => {
  const modal = document.getElementById('whatsNewModal') as HTMLDialogElement | null;
  if (modal?.open) modal.close();
  const ver = String((state as { appVersion?: string }).appVersion || '3.4.1').replace(/^v/i, '');
  localStorage.setItem('codepulse_last_launched_version', ver);
  await api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ lastLaunchedVersion: ver })
  }).catch(() => undefined);
};

function syncQueueCounterUi(active: number, concurrency: number, queued = 0): void {
  const safeActive = Math.max(0, Math.round(Number.isFinite(active) ? active : 0));
  const safeConc = Math.max(1, Math.round(Number.isFinite(concurrency) ? concurrency : 4));
  const safeQueued = Math.max(0, Math.round(Number.isFinite(queued) ? queued : 0));
  const label = safeQueued > 0 ? `${safeActive}/${safeConc} (+${safeQueued})` : `${safeActive}/${safeConc}`;
  const qPill = document.getElementById('queuePill');
  if (qPill) qPill.textContent = `Queue: ${label}`;
  const qCounter = document.getElementById('queueCounter');
  if (qCounter) {
    qCounter.textContent = label;
    qCounter.title = safeQueued > 0
      ? `${safeActive} running, ${safeQueued} queued (max concurrency ${safeConc})`
      : `${safeActive} running of ${safeConc} concurrent scan slots`;
  }
}

async function refreshHealth(): Promise<void> {
  const h = await api('/api/health');
  if (h.version) {
    const cleanVer = String(h.version).replace(/^v/i, '');
    (state as { appVersion?: string }).appVersion = cleanVer;
    const menuVerEl = document.getElementById('menuCodePulseVer');
    if (menuVerEl) menuVerEl.textContent = `v${cleanVer}`;
    const menuWhatsNewEl = document.getElementById('menuWhatsNewBtn');
    if (menuWhatsNewEl) menuWhatsNewEl.textContent = `What's New in v${cleanVer}`;
    const updStatusEl = document.getElementById('settingsUpdateStatus');
    if (updStatusEl && /^Current version:/i.test(updStatusEl.textContent || '')) {
      updStatusEl.textContent = `Current version: v${cleanVer}`;
    }
    const wizBadge = document.getElementById('wizHeroBadge');
    if (wizBadge) wizBadge.textContent = `v${cleanVer} · Local-First AI Intelligence`;
  }
  const aiEl = document.getElementById('aiStatusPill');
  if (aiEl) {
    const profLabel = h.activeProfileName ? `[${h.activeProfileName}] ` : '';
    const airTag = h.airGapMode ? ' · Air-Gap' : '';
    aiEl.innerHTML = `<span class="status-dot ${h.aiConfigured ? 'ok' : 'warn'}"></span><span>AI: ${escapeHtml(profLabel)}${escapeHtml(h.aiProvider)}/${escapeHtml(h.aiModel)}${escapeHtml(airTag)} ${h.aiConfigured ? 'Ready' : '(Setup)'}</span>`;
    aiEl.onclick = () => win.openSettingsModal('ai');
  }
  const ghEl = document.getElementById('ghStatusPill');
  if (ghEl) {
    ghEl.innerHTML = `<span class="status-dot ${h.githubConnected ? 'ok' : ''}"></span><span>${h.githubConnected ? 'GitHub Connected' : 'GitHub: Connect'}</span>`;
  }
  syncPrAuthorPreviewBadges(h.githubPostsAs, Boolean(h.githubIsBotIdentity));
  syncQueueCounterUi(Number(h.activeJobs ?? 0), Number(h.concurrency ?? 4), Number(h.queuedJobs ?? h.pendingJobs ?? 0));

  if (!state.onboardingChecked) {
    state.onboardingChecked = true;
    const s = await api('/api/settings').catch(() => ({}));
    if (s.onboardingState) {
      state.onboardingState = {
        ...state.onboardingState,
        ...s.onboardingState,
        steps: { ...state.onboardingState.steps, ...(s.onboardingState.steps || {}) }
      };
    }
    renderOnboardingResumePill();
    const isCompleted = Boolean(state.onboardingState.completed || s.consentCompleted);
    const isDeferred = Boolean(state.onboardingState.deferred);
    if (!isCompleted && !isDeferred && (!h.aiConfigured || h.reposCount === 0 || !s.consentCompleted)) {
      win.openOnboardingWizard(!h.aiConfigured ? 0 : !h.githubConnected ? 2 : h.reposCount === 0 ? 3 : 4);
    } else if (isCompleted && h.version) {
      const curVer = String(h.version).replace(/^v/i, '');
      const seenVer = String(s.lastLaunchedVersion || localStorage.getItem('codepulse_last_launched_version') || '').replace(/^v/i, '');
      if (seenVer && compareSemverClient(curVer, seenVer) > 0) {
        const badge = document.getElementById('whatsNewBadge');
        const span = document.getElementById('whatsNewVerSpan');
        if (badge) badge.textContent = `Just Updated · v${curVer}`;
        if (span) span.textContent = `v${curVer}`;
        safeShowModal('whatsNewModal');
      } else if (!seenVer) {
        localStorage.setItem('codepulse_last_launched_version', curVer);
        void api('/api/settings', { method: 'PUT', body: JSON.stringify({ lastLaunchedVersion: curVer }) }).catch(() => undefined);
      }
    }
  }
}

let elapsedTickerHandle: ReturnType<typeof setInterval> | null = null;
let lastHydratedJobKey = '';

function formatElapsedHhMmSs(startIso?: string | null, endIso?: string | null): string {
  if (!startIso) return '00:00:00';
  const startMs = Date.parse(startIso);
  if (!Number.isFinite(startMs)) return '00:00:00';
  const endMs = endIso ? Date.parse(endIso) : Date.now();
  const secs = Math.max(0, Math.floor(((Number.isFinite(endMs) ? endMs : Date.now()) - startMs) / 1000));
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function updateLiveElapsedDom(): void {
  document.querySelectorAll<HTMLElement>('[data-job-elapsed]').forEach((node) => {
    const jid = node.dataset.jobElapsed || '';
    const job = state.jobs.find((x) => x.id === jid);
    if (!job) return;
    const isActive = job.status === 'running' || job.status === 'queued';
    const startRef = job.startedAt || job.createdAt;
    if (!startRef) return;
    node.textContent = `⏱ Elapsed: ${formatElapsedHhMmSs(startRef, isActive ? null : job.completedAt)}`;
  });
}

function syncActiveElapsedTicker(): void {
  const hasRunning = state.jobs.some((j) => j.status === 'running' || j.status === 'queued');
  if (hasRunning && !elapsedTickerHandle) {
    elapsedTickerHandle = setInterval(updateLiveElapsedDom, 1000);
  } else if (!hasRunning && elapsedTickerHandle) {
    clearInterval(elapsedTickerHandle);
    elapsedTickerHandle = null;
  }
}

let previousTabCounts: Record<string, number> = {};
let mcpBridgeNeedsAttention = false;

function setTabBadge(tabName: string, count: number, tone: 'default' | 'muted' | 'warn' | 'danger' | 'accent' = 'default'): void {
  const el = document.getElementById(`tabBadge-${tabName}`);
  if (!el) return;
  const activeTab = document.querySelector<HTMLElement>('#mainTabs .tab.active')?.dataset.tab || 'findings';
  const prev = previousTabCounts[tabName] ?? 0;
  const safeCount = Math.max(0, count);
  previousTabCounts[tabName] = safeCount;
  el.textContent = safeCount > 999 ? '999+' : String(safeCount);
  el.title = safeCount > 0 ? `${safeCount}` : '';
  el.classList.remove('is-warn', 'is-danger', 'is-accent', 'is-muted', 'tab-dot-only');
  if (tone !== 'default') el.classList.add(`is-${tone}`);
  el.classList.toggle('hidden', safeCount <= 0);
  if (safeCount > prev && activeTab !== tabName && safeCount > 0) {
    el.classList.add('has-unseen');
  }
}

export function updateWorkbenchTabBadges(): void {
  const selJob = state.selectedJobId ? state.fullJobCache[state.selectedJobId] : undefined;
  const allFindings = selJob?.resultJson?.findings || [];
  const openFindings = allFindings.filter((f) => f.status !== 'verified_fixed');
  const criticalCount = openFindings.filter((f) => f.severity === 'critical').length;
  const highCount = openFindings.filter((f) => f.severity === 'high').length;
  const findingsTone = criticalCount > 0 ? 'danger' : highCount > 0 ? 'warn' : 'default';
  setTabBadge('findings', openFindings.length, findingsTone);

  const graphEdgesCount =
    openFindings.length > 0
      ? openFindings.filter((f) => (f.call_path?.length || 0) > 0 || (f.blast_radius?.impacted_files?.length || 0) > 0).length
      : 0;
  setTabBadge('graph', graphEdgesCount, graphEdgesCount > 0 ? 'accent' : 'default');

  const archAlerts = openFindings.filter((f) => f.architectureSplitPlan || f.category === 'architecture').length;
  setTabBadge('mainAudit', archAlerts, archAlerts > 0 ? 'warn' : 'default');

  const trendAlerts = openFindings.filter((f) => Boolean(f.cveId || f.cisaKev)).length;
  setTabBadge('trends', trendAlerts, trendAlerts > 0 ? 'danger' : 'default');

  const seoGeoIssues = openFindings.filter((f) => f.category === 'seo' || f.category === 'geo' || f.category === 'a11y' || /^CP-(?:SEO|GEO|DAST)-/i.test(f.rule_id || '')).length;
  setTabBadge('seoGeo', seoGeoIssues, seoGeoIssues > 0 ? 'warn' : 'default');

  const generatedDocSections = state.selectedRepoId && state.docsCache
    ? ['architectureMd', 'sequenceDiagramMd', 'apiCatalogMd', 'databaseErdMd', 'rbacMatrixMd']
        .filter((k) => Boolean(state.docsCache?.[k]?.trim()))
        .length
    : 0;
  setTabBadge('docs', generatedDocSections, generatedDocSections > 0 ? 'accent' : 'default');

  const rulesHits = openFindings.filter((f) => f.status === 'ignored' || f.status === 'suppressed').length;
  const rulesLoadedCount = Number((state as { activeRulesCount?: number }).activeRulesCount ?? 0);
  const rulesTotalBadge = rulesHits + rulesLoadedCount;
  setTabBadge('rules', rulesTotalBadge, rulesTotalBadge > 0 ? 'accent' : 'default');

  const bridgeBadge = document.getElementById('tabBadge-bridge');
  if (bridgeBadge) {
    bridgeBadge.textContent = '';
    bridgeBadge.classList.remove('is-danger', 'is-accent', 'is-muted', 'has-unseen');
    bridgeBadge.classList.add('tab-dot-only', 'is-warn');
    bridgeBadge.classList.toggle('hidden', !mcpBridgeNeedsAttention);
    bridgeBadge.title = mcpBridgeNeedsAttention ? 'Detected coding agents can be connected on this tab' : '';
  }
}

async function hydrateAllWorkbenchTabs(jobId?: string | null): Promise<void> {
  const targetJob = jobId ? state.fullJobCache[jobId] || state.jobs.find((j) => j.id === jobId) : undefined;
  if (!targetJob || targetJob.status !== 'completed') return;
  const key = `${targetJob.id}:${targetJob.status}:${targetJob.completedAt || ''}`;
  if (lastHydratedJobKey === key) return;
  lastHydratedJobKey = key;

  let fullJob = targetJob;
  if (!fullJob.resultJson) {
    const fetched = await api<{ job?: typeof targetJob }>(`/api/jobs/${encodeURIComponent(targetJob.id)}`).catch(() => ({ job: undefined }));
    if (fetched.job) {
      state.fullJobCache[targetJob.id] = fetched.job;
      fullJob = fetched.job;
    }
  }

  renderSeoVitalsStudioShell();
  hydrateSeoGeoFromJob(fullJob);
  updateWorkbenchTabBadges();
  const loadCachedDocsIfPresent = async () => {
    if (!state.selectedRepoId) {
      state.docsCache = null;
      updateWorkbenchTabBadges();
      return;
    }
    const cachedRes = await api<{ docs?: Record<string, string> | null }>(`/api/docs/${encodeURIComponent(state.selectedRepoId)}`).catch(() => ({ docs: null }));
    state.docsCache = cachedRes.docs || null;
    updateWorkbenchTabBadges();
  };
  void Promise.allSettled([
    loadGraph(),
    loadPulseAndSlices(),
    loadSecurityTrends(),
    loadCachedDocsIfPresent(),
    win.loadRepoAutomationUi?.(),
    win.loadCodePulseIgnoreUi?.()
  ]);
}

async function refreshJobs(): Promise<void> {
  const data = await api('/api/jobs');
  state.jobs = data.jobs || [];
  const runningInCards = state.jobs.filter((j) => j.status === 'running').length;
  const queuedInCards = state.jobs.filter((j) => j.status === 'queued').length;
  syncQueueCounterUi(
    typeof data.activeCount === 'number' ? data.activeCount : runningInCards,
    Number(data.concurrency ?? 4),
    typeof data.pendingCount === 'number' ? data.pendingCount : queuedInCards
  );
  if (!state.selectedJobId && state.jobs.length > 0 && !state.findingsViewCleared) {
    state.selectedJobId = state.jobs[0]!.id;
  }
  const el = document.getElementById('jobList');
  if (el) {
    el.innerHTML = state.jobs
      .slice(0, 14)
      .map((j) => {
        const canCancel = j.status === 'queued' || j.status === 'running';
        const canRetry = j.status === 'completed' || j.status === 'failed' || j.status === 'cancelled';
        const repoObj = state.repos.find((r) => r.id === j.repoId);
        const repoLabel = j.repoName || repoObj?.name || 'workspace';
        const prLabel = j.prNumber ? ` · PR #${j.prNumber}` : '';
        const statusCls =
          j.status === 'completed'
            ? j.mergeGatePassed
              ? 'pill-ok'
              : 'pill-danger'
            : j.status === 'cancelled' || j.status === 'failed'
              ? 'pill-muted'
              : 'pill-accent';
        const stepText = j.currentStep || '';
        const needsDetails = stepText.length > 90;
        const startRef = j.startedAt || j.createdAt;
        const elapsedStr = startRef ? formatElapsedHhMmSs(startRef, canCancel ? null : j.completedAt) : '';
        const modelMatch = /^\[([^\]]+)\]/.exec(stepText);
        const modelBadge = (j as { resultJson?: { pipelineMetrics?: { discoveryModel?: string } } }).resultJson?.pipelineMetrics?.discoveryModel || modelMatch?.[1] || '';
        return `
        <div class="list-item ${j.id === state.selectedJobId ? 'active' : ''}" onclick="selectJob('${j.id}')">
          <div class="finding-top">
            <strong>${escapeHtml(repoLabel)}${escapeHtml(prLabel)} · ${escapeHtml(j.mode)}</strong>
            <span class="row-gap">${modelBadge ? `<span class="pill pill-muted mono" style="font-size:10px">${escapeHtml(modelBadge)}</span>` : ''}<span class="pill ${statusCls}">${j.status}</span></span>
          </div>
          <div class="muted job-step-clamp" title="${escapeHtml(stepText)}">${escapeHtml(j.target)} · ${escapeHtml(stepText)} (${j.progress}%)</div>
          ${elapsedStr ? `<div class="muted mono" style="font-size:10.5px;margin-top:2px" data-job-elapsed="${escapeHtml(j.id)}">⏱ Elapsed: ${elapsedStr}</div>` : ''}
          <div class="progress-bar"><div class="progress-fill" style="width:${j.progress}%"></div></div>
          <div class="finding-actions" onclick="event.stopPropagation()">
            ${needsDetails ? `<button class="btn btn-xs btn-ghost" onclick="showJobDetailsModal('${j.id}')">Details</button>` : ''}
            ${canCancel ? `<button class="btn btn-xs btn-danger" onclick="cancelJob('${j.id}', this)">Cancel</button>` : ''}
            ${canRetry ? `<button class="btn btn-xs btn-ghost" onclick="retryJob('${j.id}', this)">Retry</button>` : ''}
          </div>
        </div>`;
      })
      .join('');
  }
  syncActiveElapsedTicker();

  const activeSelected = state.jobs.find((j) => j.id === state.selectedJobId && (j.status === 'running' || j.status === 'queued'));
  if (activeSelected && (!state.activeSse || state.activeSse.readyState === 2)) {
    subscribeJobSse(activeSelected.id, (ev) => {
      if (ev.type === 'job_completed' || ev.type === 'job_failed') {
        delete state.fullJobCache[activeSelected.id];
        void refreshJobs();
        if (ev.type === 'job_completed') void hydrateAllWorkbenchTabs(activeSelected.id);
      } else if (ev.job) {
        const idx = state.jobs.findIndex((x) => x.id === activeSelected.id);
        if (idx >= 0) {
          state.jobs[idx] = { ...state.jobs[idx]!, ...(ev.job as Partial<typeof state.jobs[number]>) };
          const banner = document.getElementById('jobHeaderBanner');
          if (banner && (state.jobs[idx]!.status === 'running' || state.jobs[idx]!.status === 'queued')) {
            renderLiveJobStepperBanner(banner, state.jobs[idx]!);
          }
        }
      }
    });
  }

  await renderSelectedJob();
  updateWorkbenchTabBadges();
  if (state.selectedJobId) {
    const sel = state.jobs.find((j) => j.id === state.selectedJobId);
    if (sel?.status === 'completed') void hydrateAllWorkbenchTabs(sel.id);
  }
}

async function loadPulseAndSlices(btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) return;
  const run = async () => {
    const [pulse, graph] = await Promise.all([
      api(`/api/pulse/${state.selectedRepoId}`).catch(() => ({ currentScore: 100, history: [] })),
      api(`/api/graph/${state.selectedRepoId}`).catch(() => ({ slices: [] }))
    ]);
    const score = pulse.currentScore ?? 100;
    const topPill = document.getElementById('pulseScorePill');
    if (topPill) topPill.innerHTML = `<span class="status-dot ${score >= 85 ? 'ok' : 'warn'}"></span><span>Pulse: ${score}/100</span>`;
    const bigNum = document.getElementById('pulseBigNumber');
    if (bigNum) {
      bigNum.textContent = `${score}`;
      bigNum.style.color = score >= 85 ? 'var(--green)' : score >= 60 ? 'var(--amber)' : 'var(--red)';
    }
    const hist = pulse.history || [];
    const latest = hist[hist.length - 1];
    const brk = document.getElementById('pulseBreakdown');
    if (brk) brk.textContent = latest ? `${latest.criticalCount} Critical · ${latest.highCount} High · ${latest.mediumCount} Medium` : 'No historical scans yet';
    const pts = hist.length > 0 ? hist : [{ pulseScore: score }];
    const w = 420;
    const h = 72;
    const coords = pts.map((p: { pulseScore: number }, i: number) => {
      const x = pts.length === 1 ? w / 2 : Math.round((i / (pts.length - 1)) * (w - 20)) + 10;
      const y = Math.round(h - 10 - ((p.pulseScore || 0) / 100) * (h - 20));
      return `${x},${y}`;
    });
    const sparkWrap = document.getElementById('pulseSparklineWrap');
    if (sparkWrap) {
      sparkWrap.innerHTML = `<svg width="100%" height="${h}" viewBox="0 0 ${w} ${h}" style="background:var(--surface-3);border:1px solid var(--border);border-radius:6px"><polyline fill="none" stroke="var(--accent)" stroke-width="2" points="${coords.join(' ')}" />${coords.map((c: string) => { const [cx, cy] = c.split(','); return `<circle cx="${cx}" cy="${cy}" r="3.5" fill="var(--green)" />`; }).join('')}</svg>`;
    }
    const slices = graph.slices || [];
    const sWrap = document.getElementById('slicesContainer');
    if (sWrap) {
      sWrap.innerHTML =
        slices.length === 0
          ? '<div class="muted">Run Scan Main Branch to partition semantic feature slices.</div>'
          : slices
              .map(
                (s: { name: string; domain: string; riskScore: number; status: string; files?: string[] }) => `
        <div class="card clickable" onclick="switchTab('findings')">
          <div class="finding-top"><strong>${escapeHtml(s.name)}</strong><span class="pill ${s.riskScore >= 60 ? 'pill-danger' : 'pill-muted'}">${s.riskScore}/100</span></div>
          <div class="muted mono" style="margin-top:4px">${escapeHtml(s.domain)} · ${s.files?.length || 0} files · ${escapeHtml(s.status)}</div>
        </div>`
              )
              .join('');
    }
    await win.loadMainAuditPageRank();
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
}

async function refreshRepos(): Promise<void> {
  const { repos } = await api('/api/repos');
  state.repos = repos || [];
  if ((!state.selectedRepoId || !state.repos.some((r) => r.id === state.selectedRepoId)) && state.repos.length > 0) {
    state.selectedRepoId = state.repos[0]!.id;
  }
  const countLbl = document.getElementById('reposCountLabel');
  if (countLbl) countLbl.textContent = `(${state.repos.length})`;
  const expandBtn = document.getElementById('repoListExpandBtn');
  if (expandBtn) expandBtn.classList.toggle('hidden', state.repos.length < 2);
  const dropHint = document.getElementById('sidebarDropHint');
  if (dropHint) {
    dropHint.classList.toggle('is-compact', state.repos.length >= 1);
    dropHint.textContent = state.repos.length >= 1 ? 'Drop folder to add' : 'Drop local folder here to add & scan';
  }
  const el = document.getElementById('repoList');
  if (el) {
    el.innerHTML =
      state.repos.length === 0
        ? `<div class="muted">${escapeHtml(t('noRepos'))}</div>`
        : state.repos
            .map(
              (r) => {
                const roleBadge =
                  r.sourceType === 'azure-devops'
                    ? '<span class="pill pill-accent">Azure DevOps</span>'
                    : r.sourceType === 'gitea'
                      ? '<span class="pill pill-accent">Gitea / Forgejo</span>'
                      : r.sourceType === 'generic-git'
                        ? '<span class="pill pill-muted">Git Remote</span>'
                        : r.sourceType === 'external_public' || r.sourceType === 'gitlab' || r.sourceType === 'bitbucket'
                          ? r.isOwnedByUser
                            ? `<span class="pill pill-ok">${escapeHtml(r.sourceType)} · Owned</span>`
                            : `<span class="pill pill-accent">${escapeHtml(r.sourceType)} · Public / PR</span>`
                          : r.githubOwner && r.githubRepo
                            ? '<span class="pill pill-muted">GitHub</span>'
                            : '<span class="pill pill-muted">Local</span>';
                const hasRemoteIdentity = Boolean(
                  r.sourceType &&
                  r.sourceType !== 'local' &&
                  (r.providerUrl || (r.githubOwner && r.githubRepo))
                );
                const remoteDisplayUrl =
                  r.providerUrl ||
                  (r.githubOwner && r.githubRepo ? `https://github.com/${r.githubOwner}/${r.githubRepo}` : '');
                const fullSub = hasRemoteIdentity
                  ? remoteDisplayUrl
                  : (r.localPath || r.providerUrl || `${r.githubOwner}/${r.githubRepo}`);
                const subTooltip = hasRemoteIdentity && r.localPath
                  ? `${fullSub} · Managed Local Cache: ${r.localPath}`
                  : fullSub;
                return `
      <div class="list-item repo-item ${r.id === state.selectedRepoId ? 'active' : ''}" onclick="selectRepo('${r.id}')">
        <div class="finding-top">
          <span class="row-gap" style="min-width:0"><img src="${generateRepoAvatarSvgUri(r.name)}" width="16" height="16" alt="" style="border-radius:4px;flex-shrink:0" /><strong title="${escapeHtml(r.name)}" style="overflow:hidden;text-overflow:ellipsis">${escapeHtml(r.name)}</strong></span>
          <span class="row-gap">${roleBadge}<button type="button" class="btn btn-xs btn-ghost" title="Remove repo" onclick="event.stopPropagation(); removeRepo('${r.id}', this)">×</button></span>
        </div>
        <div class="muted mono repo-path-sub" title="${escapeHtml(subTooltip)}">${escapeHtml(fullSub)}</div>
      </div>`;
              }
            )
            .join('');
    initSafeAutoAnimateLists();
  }
  const activeRepo = state.repos.find((r) => r.id === state.selectedRepoId) || null;
  const wsTitle = document.getElementById('activeWorkspaceTitle');
  const wsBadge = document.getElementById('activeWorkspaceBadge');
  if (wsTitle) wsTitle.textContent = activeRepo ? activeRepo.name : 'CodePulse Workbench';
  if (wsBadge) {
    wsBadge.textContent = activeRepo
      ? activeRepo.githubOwner && activeRepo.githubRepo
        ? `${activeRepo.githubOwner}/${activeRepo.githubRepo}`
        : activeRepo.localPath || 'Local Repo'
      : 'No active repo';
    wsBadge.className = activeRepo ? 'pill pill-accent' : 'pill pill-muted';
  }
  syncLaunchPostGhVisibility();
  await Promise.all([win.refreshOpenPrs(), win.refreshPreFlightEstimate(), loadPulseAndSlices()]);
}

function syncLaunchPostGhVisibility(): void {
  const activeRepo = state.repos.find((r) => r.id === state.selectedRepoId) || null;
  const isLocalOnly = !activeRepo || activeRepo.sourceType === 'local' || (!activeRepo.githubOwner && !activeRepo.providerUrl);
  const autoPrBtn = document.getElementById('autoReviewPrToggleBtn') as HTMLButtonElement | null;
  if (autoPrBtn) {
    autoPrBtn.classList.toggle('hidden', isLocalOnly);
    autoPrBtn.disabled = isLocalOnly;
  }
  const menuAutoPrBtn = document.getElementById('menuAutoReviewPrBtn') as HTMLButtonElement | null;
  if (menuAutoPrBtn) {
    menuAutoPrBtn.disabled = isLocalOnly;
  }
  const btnRefreshPrs = document.getElementById('btnRefreshPrs') as HTMLButtonElement | null;
  if (btnRefreshPrs) {
    btnRefreshPrs.classList.toggle('hidden', isLocalOnly);
    btnRefreshPrs.disabled = isLocalOnly;
  }
  const btnReviewLocal = document.getElementById('btnReviewLocal') as HTMLButtonElement | null;
  if (btnReviewLocal) {
    btnReviewLocal.textContent = isLocalOnly ? 'Quick Changes' : 'Open PRs';
    btnReviewLocal.setAttribute(
      'data-tip',
      isLocalOnly
        ? 'Review uncommitted local changes in your working tree'
        : 'Open scan options to pick an open Pull Request from this repository'
    );
  }
  const btnPollGithub = document.getElementById('btnPollGithub') as HTMLButtonElement | null;
  if (btnPollGithub) {
    btnPollGithub.classList.toggle('hidden', isLocalOnly);
    btnPollGithub.disabled = isLocalOnly;
  }

  const targetSel = document.getElementById('launchTarget') as HTMLSelectElement | null;
  const tgt = targetSel?.value || 'local_uncommitted';
  const wrap = document.getElementById('launchPostGhWrap');
  const cb = document.getElementById('launchPostGh') as HTMLInputElement | null;
  const hasRemotePrSupport = Boolean(
    activeRepo &&
    activeRepo.sourceType !== 'local' &&
    (Boolean(activeRepo.githubOwner && activeRepo.githubRepo) || Boolean(activeRepo.providerUrl))
  );
  const canPostPr = hasRemotePrSupport && tgt !== 'local_uncommitted' && tgt !== 'docs';
  if (wrap) wrap.classList.toggle('hidden', !canPostPr);
  if (cb) {
    cb.disabled = !canPostPr;
    cb.checked = canPostPr;
  }
}

win.runSecondaryWorkspaceAction = async (btnEl?: HTMLElement | null) => {
  const activeRepo = state.repos.find((r) => r.id === state.selectedRepoId) || null;
  const isLocalOnly = !activeRepo || activeRepo.sourceType === 'local' || (!activeRepo.githubOwner && !activeRepo.providerUrl);
  if (isLocalOnly) {
    await win.runAction('local_uncommitted', 'debate', btnEl);
    return;
  }
  const drawer = document.getElementById('scanConfigDrawer');
  if (drawer && !drawer.classList.contains('is-open')) {
    win.toggleScanConfigDrawer?.(true);
  }
  const targetSel = document.getElementById('launchTarget') as HTMLSelectElement | null;
  if (targetSel) {
    targetSel.value = 'pr';
    syncCustomSelectFace(targetSel);
    win.onLaunchTargetChange?.();
  }
  await win.refreshOpenPrs?.(btnEl);
};

function getMcpConfigs() {
  const origin = window.location.origin;
  return {
    stdio: JSON.stringify({ mcpServers: { codepulse: { command: 'npx', args: ['-y', '@codepulse-oss/cli', 'mcp', '--stdio'] } } }, null, 2),
    http: JSON.stringify({ mcpServers: { codepulse: { url: `${origin}/mcp`, headers: state.authToken ? { Authorization: `Bearer ${state.authToken}` } : undefined } } }, null, 2)
  };
}

function renderMcpConfigBox(): void {
  const el = document.getElementById('mcpConfigSnippet');
  if (el) el.textContent = getMcpConfigs().http;
}

function renderPendingPrBanner(pendingPrs: Array<Record<string, unknown>>): void {
  const banner = document.getElementById('pendingPrBanner');
  const txt = document.getElementById('pendingPrText');
  const actions = document.getElementById('pendingPrActions');
  if (!banner || !txt || !actions) return;

  const list = Array.isArray(pendingPrs) ? pendingPrs : [];
  if (list.length === 0) {
    banner.classList.add('hidden');
    return;
  }

  banner.classList.remove('hidden');
  const first = list[0]!;
  const repoSlug = `${String(first.owner || '')}/${String(first.repo || '')}`;

  txt.replaceChildren();
  const strongEl = document.createElement('strong');
  strongEl.textContent = `${list.length} open PR update(s) detected`;
  txt.appendChild(strongEl);
  txt.appendChild(document.createTextNode(' on '));
  const codeEl = document.createElement('code');
  codeEl.textContent = repoSlug;
  txt.appendChild(codeEl);
  if (first.prNumber) {
    const prNum = Number.parseInt(String(first.prNumber), 10);
    const titlePreview = first.title ? `: ${String(first.title).slice(0, 60)}` : '';
    txt.appendChild(document.createTextNode(` (e.g. PR #${Number.isFinite(prNum) ? prNum : ''}${titlePreview})`));
  }

  actions.replaceChildren();
  const reviewBtn = document.createElement('button');
  reviewBtn.type = 'button';
  reviewBtn.className = 'btn btn-sm btn-primary';
  reviewBtn.textContent = 'Review Now';
  reviewBtn.addEventListener('click', () => win.reviewPendingPr(reviewBtn));

  const dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.className = 'btn btn-sm btn-ghost';
  dismissBtn.textContent = 'Dismiss';
  dismissBtn.addEventListener('click', () => win.dismissPendingPrs(dismissBtn));

  actions.appendChild(reviewBtn);
  actions.appendChild(dismissBtn);
}

async function refreshPendingPrs(): Promise<void> {
  const res = await api('/api/github/pending-prs').catch(() => ({ pendingPrs: [] }));
  renderPendingPrBanner(res.pendingPrs || []);
}

function maybeShowFirstScanStarPrompt(): void {
  if (state.starPromptDismissed || !state.consentCompleted) return;
  if (document.getElementById('starToastBanner')) return;
  const stack = document.getElementById('toastStack');
  if (!stack) return;
  const el = document.createElement('div');
  el.id = 'starToastBanner';
  el.className = 'toast toast-info';
  const body = document.createElement('div');
  body.className = 'form-stack';
  const strong = document.createElement('strong');
  strong.textContent = 'First scan complete!';
  const desc = document.createElement('span');
  desc.textContent = 'Find CodePulse useful? A quick GitHub star supports open-source development.';
  const row = document.createElement('div');
  row.className = 'row-gap';
  const starLink = document.createElement('a');
  starLink.className = 'btn btn-sm btn-primary';
  starLink.href = 'https://github.com/codepulse-oss/CodePulse';
  starLink.target = '_blank';
  starLink.rel = 'noreferrer';
  starLink.textContent = 'Star on GitHub ⭐';
  starLink.addEventListener('click', (ev) => {
    openExternalDoc(ev, starLink.href);
    void win.dismissStarPrompt(false);
  });
  const laterBtn = document.createElement('button');
  laterBtn.type = 'button';
  laterBtn.className = 'btn btn-sm btn-ghost';
  laterBtn.textContent = 'Maybe Later';
  laterBtn.addEventListener('click', () => win.dismissStarPrompt(false));
  row.appendChild(starLink);
  row.appendChild(laterBtn);
  body.appendChild(strong);
  body.appendChild(desc);
  body.appendChild(row);
  el.appendChild(body);
  stack.appendChild(el);
}

// Global click handler invoked directly by interactive Mermaid diagrams (`click nodeId call codepulseOpenFromDiagram(...)`)
win.codepulseOpenFromDiagram = (fileOrSymbol: string) => {
  if (!fileOrSymbol) return;
  const search = document.getElementById('findingsSearchInput') as HTMLInputElement | null;
  if (search) search.value = fileOrSymbol;
  win.switchTab('findings');
  void renderSelectedJob();
  showToast('info', `Filtered findings to "${fileOrSymbol}" from architecture diagram.`);
};

win.exportMermaidDiagram = async (boxId: string, format: 'svg' | 'png' | 'mmd', rawSrcEncoded: string) => {
  const box = document.getElementById(boxId);
  if (format === 'mmd') {
    const raw = decodeURIComponent(rawSrcEncoded);
    const blob = new Blob([raw], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${boxId}.mmd`;
    a.click();
    showToast('ok', 'Exported Mermaid (.mmd) source.');
    return;
  }
  const svgEl = box?.querySelector('svg');
  if (!svgEl) return showToast('err', 'SVG diagram unavailable to export.');
  if (!svgEl.getAttribute('xmlns')) svgEl.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  let svgText = new XMLSerializer().serializeToString(svgEl);
  if (!svgText.includes('xmlns=')) {
    svgText = svgText.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
  }
  if (format === 'svg') {
    const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${boxId}.svg`;
    a.click();
    showToast('ok', 'Exported diagram as SVG.');
    return;
  }
  // PNG conversion via canvas using viewBox / bounding dimensions
  const vb = svgEl.getAttribute('viewBox')?.trim().split(/\s+/).map(Number) || [];
  const rect = svgEl.getBoundingClientRect();
  const baseW = vb.length === 4 && Number.isFinite(vb[2]) && vb[2]! > 0 ? vb[2]! : Math.max(800, rect.width || 800);
  const baseH = vb.length === 4 && Number.isFinite(vb[3]) && vb[3]! > 0 ? vb[3]! : Math.max(480, rect.height || 480);
  const img = new Image();
  const svgBlob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(900, Math.round((img.width || baseW) * 2));
    canvas.height = Math.max(520, Math.round((img.height || baseH) * 2));
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--surface').trim() || '#0f172a';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob((pngBlob) => {
        if (pngBlob) {
          const a = document.createElement('a');
          a.href = URL.createObjectURL(pngBlob);
          a.download = `${boxId}.png`;
          a.click();
          showToast('ok', 'Exported diagram as PNG.');
        }
      });
    }
    URL.revokeObjectURL(url);
  };
  img.onerror = () => {
    URL.revokeObjectURL(url);
    showToast('err', 'Failed to rasterize SVG diagram to PNG.');
  };
  img.src = url;
};

function renderMarkdownChunkToHtml(chunk: string, searchQuery = ''): string {
  const safeHtml = renderMarkdownAstSafeHtml(chunk);
  if (!searchQuery.trim()) return safeHtml;
  const tpl = document.createElement('template');
  tpl.innerHTML = safeHtml;
  const q = searchQuery.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(${q})`, 'gi');
  const walk = document.createTreeWalker(tpl.content, NodeFilter.SHOW_TEXT);
  const nodes: Text[] = [];
  let cur: Node | null;
  while ((cur = walk.nextNode())) {
    if (cur.parentElement && !['SCRIPT', 'STYLE', 'CODE', 'PRE'].includes(cur.parentElement.tagName)) {
      nodes.push(cur as Text);
    }
  }
  for (const txtNode of nodes) {
    const val = txtNode.nodeValue || '';
    if (!re.test(val)) continue;
    re.lastIndex = 0;
    const span = document.createElement('span');
    span.innerHTML = val
      .split(re)
      .map((part, idx) => (idx % 2 === 1 ? `<mark class="md-hit">${escapeHtml(part)}</mark>` : escapeHtml(part)))
      .join('');
    txtNode.replaceWith(span);
  }
  return tpl.innerHTML;
}

function cleanupOrphanMermaidBombs(): void {
  document.querySelectorAll('body > [id^="dmermaid"], body > [id^="dmmd"], body > svg[aria-roledescription="error"]').forEach((el) => el.remove());
  document.querySelectorAll('body > div').forEach((el) => {
    if (el.id === 'toastStack' || el.classList.contains('app-shell') || el.classList.contains('cp-tooltip')) return;
    const txt = el.textContent || '';
    if (txt.includes('Syntax error in text') || el.querySelector('svg[aria-roledescription="error"]')) {
      el.remove();
    }
  });
}

async function renderMarkdownWithMermaid(markdown: string, searchQuery = ''): Promise<void> {
  const outEl = document.getElementById('docsOutput');
  if (!outEl) return;
  const src = String(markdown || '');
  if (!src.trim()) {
    outEl.innerHTML = '<div class="card muted">Select a repository or click "Generate Project Docs" to render living architecture documentation.</div>';
    return;
  }
  const parts = src.split(/```mermaid\s*\r?\n([\s\S]*?)```/g);
  outEl.innerHTML = '';
  const mmd = (
    globalThis as unknown as {
      mermaid?: {
        initialize: (o: unknown) => void;
        parse?: (txt: string, opts?: unknown) => Promise<unknown>;
        render: (id: string, txt: string, container?: HTMLElement) => Promise<{ svg: string }>;
      };
    }
  ).mermaid;
  for (let i = 0; i < parts.length; i++) {
    const chunk = parts[i] ?? '';
    if (!chunk.trim()) continue;
    if (i % 2 === 0) {
      const proseWrap = document.createElement('div');
      proseWrap.innerHTML = renderMarkdownChunkToHtml(chunk.trim(), searchQuery);
      outEl.appendChild(proseWrap);
    } else {
      const boxId = `mmd-box-${Date.now()}-${i}`;
      const wrap = document.createElement('div');
      wrap.className = 'card form-stack';
      const toolbar = document.createElement('div');
      toolbar.className = 'card-header';
      const enc = encodeURIComponent(chunk.trim());
      toolbar.innerHTML = `
        <span class="pill pill-accent">Interactive Architecture Diagram (Click nodes to jump)</span>
        <div class="row-gap">
          <button type="button" class="btn btn-xs btn-ghost" onclick="zoomMermaidBox('${boxId}', 0.85)" data-tip="Zoom out diagram">-</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="zoomMermaidBox('${boxId}', 1)" data-tip="Reset diagram zoom">Reset</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="zoomMermaidBox('${boxId}', 1.2)" data-tip="Zoom in diagram">+</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="toggleRoughSketchOnDiagram('${boxId}')" data-tip="Hand-drawn roughjs frame">Sketch</button>
          <button type="button" class="btn btn-xs btn-secondary" onclick="openMermaidLightbox('${boxId}')" data-tip="Open diagram fullscreen">Fullscreen</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="exportMermaidDiagram('${boxId}', 'svg', '${enc}')" data-tip="Download SVG vector">SVG</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="exportMermaidDiagram('${boxId}', 'png', '${enc}')" data-tip="Download PNG image">PNG</button>
          <button type="button" class="btn btn-xs btn-ghost" onclick="exportMermaidDiagram('${boxId}', 'mmd', '${enc}')" data-tip="Download Mermaid source">.mmd</button>
        </div>`;
      const box = document.createElement('div');
      box.id = boxId;
      box.className = 'mermaid-box';
      const sandbox = document.createElement('div');
      sandbox.style.cssText = 'position:fixed;left:-99999px;top:-99999px;width:960px;visibility:hidden;pointer-events:none';
      document.body.appendChild(sandbox);
      if (mmd?.render) {
        try {
          mmd.initialize({
            startOnLoad: false,
            securityLevel: 'loose',
            suppressErrorRendering: true,
            theme: state.theme === 'light' || state.theme === 'paper' ? 'default' : 'dark'
          });
          if (typeof mmd.parse === 'function') {
            await mmd.parse(chunk.trim(), { suppressErrors: false });
          }
          const { svg } = await mmd.render(`mmd-${Date.now()}-${i}`, chunk.trim(), sandbox);
          if (!svg || svg.includes('Syntax error in text') || svg.includes('aria-roledescription="error"')) {
            throw new Error('Invalid Mermaid SVG output');
          }
          box.innerHTML = svg;
          attachMermaidInteractiveControls(boxId);
          box.querySelectorAll<SVGElement>('g.node, g.actor, .nodeLabel').forEach((nodeEl) => {
            nodeEl.addEventListener('click', () => {
              const label = (nodeEl.textContent || '').trim().split(/\s+/)[0] || '';
              if (label && label.length >= 2) win.codepulseOpenFromDiagram(label);
            });
          });
        } catch {
          box.innerHTML = `<pre class="code-block">${escapeHtml(chunk)}</pre>`;
        } finally {
          sandbox.remove();
          cleanupOrphanMermaidBombs();
        }
      } else {
        sandbox.remove();
        box.innerHTML = `<pre class="code-block">${escapeHtml(chunk)}</pre>`;
      }
      wrap.appendChild(toolbar);
      wrap.appendChild(box);
      outEl.appendChild(wrap);
    }
  }
}

async function loadModelCatalog(): Promise<void> {
  const res = await api<{
    models?: Record<string, string[]>;
    providers?: Array<{ id: string; name: string; hasFreeTier?: boolean; isLocal?: boolean; defaultModels?: string[] }>;
  }>('/api/settings/models');
  state.modelCatalog = res.models || {};
  if (Array.isArray(res.providers) && res.providers.length > 0) {
    populateProviderSelectsFromCatalog(res.providers);
  }
  populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel');
  populateModelDropdown('wizProvider', 'wizModel', 'wizCustomModel');
  void refreshUniversalModelCatalogUi(null, false);
}

async function refreshAll(): Promise<void> {
  await loadModelCatalog();
  const [, , , , , , upd] = await Promise.all([
    refreshHealth(),
    refreshRepos(),
    refreshJobs(),
    win.loadBridgePlatforms(),
    win.loadOutputRule(),
    loadSettings(),
    api('/api/app/update-status'),
    refreshPendingPrs()
  ]);
  renderUpdateState(upd);
}

let activeWsSocket: WebSocket | null = null;
let wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;

function connectWs(): void {
  if (activeWsSocket && (activeWsSocket.readyState === WebSocket.OPEN || activeWsSocket.readyState === WebSocket.CONNECTING)) {
    return;
  }
  if (wsReconnectTimer) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const tokenParam = state.authToken ? `?token=${encodeURIComponent(state.authToken)}` : '';
  const ws = new WebSocket(`${proto}//${location.host}/ws${tokenParam}`);
  activeWsSocket = ws;
  ws.onmessage = (ev) => {
    let isLifecycleEvent = false;
    try {
      const parsed = JSON.parse(ev.data) as {
        type: string;
        jobId?: string;
        title?: string;
        output?: string;
        isError?: boolean;
        activeJobs?: number;
        concurrency?: number;
        pendingPrs?: Array<Record<string, unknown>>;
      };
      isLifecycleEvent =
        parsed.type === 'job_created' ||
        parsed.type === 'job_completed' ||
        parsed.type === 'job_failed' ||
        parsed.type === 'job_cancelled';
      if (parsed.type === 'pr_updates_detected') {
        renderPendingPrBanner(parsed.pendingPrs || []);
        const count = Array.isArray(parsed.pendingPrs) ? parsed.pendingPrs.length : 0;
        if (count > 0) {
          notifyWorkspaceEvent({
            event: 'pr_detected',
            title: 'CodePulse: New PR Activity',
            body: `${count} pull request update(s) ready for review.`
          });
        }
        return;
      }
      if (parsed.type === 'terminal_output') {
        logToRunnerTerminal(String(parsed.title || 'Runner'), String(parsed.output || ''), Boolean(parsed.isError));
        return;
      }
      if (parsed.type === 'daemon_update') {
        const txt = document.getElementById('footerDaemonStatusText');
        const dot = document.querySelector('#footerDaemonStatusPill .status-dot');
        if (txt) {
          const ms = Number((parsed as { elapsedMs?: number }).elapsedMs ?? 0);
          txt.textContent = ms > 0 ? `Daemon: Watching (${ms}ms)` : 'Daemon: Watching (<15ms)';
        }
        if (dot) dot.className = `status-dot ${(parsed as { diagnosticsCount?: number }).diagnosticsCount ? 'warn' : 'ok'}`;
        return;
      }
      if (parsed.type === 'trends_updated') {
        if (document.getElementById('tab-trends')?.classList.contains('active')) void loadSecurityTrends();
      }
      if (
        parsed.type === 'queue_update' ||
        parsed.type === 'job_created' ||
        parsed.type === 'job_updated' ||
        parsed.type === 'job_completed' ||
        parsed.type === 'job_failed' ||
        parsed.type === 'job_cancelled'
      ) {
        const rawActive = parsed.activeJobs ?? (parsed as { activeCount?: number }).activeCount;
        const rawQueued = (parsed as { queuedJobs?: number; pendingCount?: number }).queuedJobs ?? (parsed as { pendingCount?: number }).pendingCount ?? 0;
        if (rawActive !== undefined) {
          syncQueueCounterUi(rawActive, parsed.concurrency || 4, rawQueued);
        }
      }
      if ((parsed.type === 'job_completed' || parsed.type === 'job_failed') && parsed.jobId) {
        delete state.fullJobCache[parsed.jobId];
        const j = state.jobs.find((x) => x.id === parsed.jobId);
        triggerDesktopOrBrowserOutcomeFeedback({
          status: parsed.type === 'job_failed' ? 'failed' : 'completed',
          repoName: j?.repoName || 'CodePulse',
          mode: j?.mode || 'scan',
          blockers: j?.resultJson?.merge_gate?.blockers_count ?? 0
        });
        if (parsed.type === 'job_completed') {
          void hydrateAllWorkbenchTabs(parsed.jobId);
          const autoSwitch = Boolean((document.getElementById('settingsAutoSwitchFindings') as HTMLInputElement | null)?.checked);
          if (autoSwitch) win.switchTab('findings');
          setTimeout(() => maybeShowFirstScanStarPrompt(), 900);
        }
      }
    } catch {
      // ignore non-json
    }
    if (state.wsRefreshTimer) clearTimeout(state.wsRefreshTimer);
    state.wsRefreshTimer = setTimeout(() => {
      void refreshJobs();
      if (isLifecycleEvent) {
        void refreshHealth();
      }
    }, 300);
  };
  ws.onclose = () => {
    if (activeWsSocket === ws) activeWsSocket = null;
    if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
    wsReconnectTimer = setTimeout(connectWs, 3000);
  };
}

// --- Register window globals for HTML & inline controls ---
win.setTheme = setTheme;
win.setLanguage = setLanguage;
win.openExternalDoc = openExternalDoc;
win.populateModelDropdown = populateModelDropdown;
win.renderModelBrowserUi = renderModelBrowserUi;
win.clearModelBrowserSearchUi = clearModelBrowserSearchUi;
win.selectCatalogModelUi = selectCatalogModelUi;
win.refreshUniversalModelCatalogUi = refreshUniversalModelCatalogUi;
win.fetchLiveModelsForProviderUi = fetchLiveModelsForProviderUi;
win.scheduleFetchLiveModelsFromKeyInput = scheduleFetchLiveModelsFromKeyInput;
win.toggleCustomModel = toggleCustomModel;
win.loadLegalDoc = loadLegalDoc;
win.openLegalReaderModal = openLegalReaderModal;
win.renderMarkdownWithMermaid = renderMarkdownWithMermaid;
win.resetAllShortcutsUi = resetAllShortcutsUi;
win.loadTelemetryPreview = loadTelemetryPreview;
win.loadSettings = () => loadSettings();
win.saveGeneralPreferences = (btnEl: HTMLElement | null) => saveGeneralPreferences(btnEl, async () => { await Promise.all([refreshHealth(), loadSettings()]); });
win.setAllFindingsExpanded = setAllFindingsExpanded;
win.showMoreInGroup = showMoreInGroup;
win.toggleWalkthroughMode = toggleWalkthroughMode;
win.downloadSarif = downloadSarif;
win.renderSelectedJob = async () => {
  await renderSelectedJob();
  updateWorkbenchTabBadges();
};
win.updateWorkbenchTabBadges = updateWorkbenchTabBadges;
win.openSplitDiffModal = openSplitDiffModal;
win.setSplitDiffMode = setSplitDiffMode;
win.setHunkCategoryFilter = setHunkCategoryFilter;
win.toggleCollapseCleanLines = toggleCollapseCleanLines;
win.toggleAutofixHunk = toggleAutofixHunk;
win.applySelectedHunksToWorktree = applySelectedHunksToWorktree;
win.revalidateFromDiff = revalidateFromDiff;
win.suppressToBaseline = suppressToBaseline;
win.loadSecurityTrends = loadSecurityTrends;
win.exportSbomFromTrendsUi = exportSbomFromTrendsUi;
win.exportTrendsChartPng = exportTrendsChartPng;
win.removeBaselineSuppressionUi = removeBaselineSuppressionUi;
win.toggleRunnerDrawer = toggleRunnerDrawer;
win.clearRunnerTerminal = clearRunnerTerminal;
win.copyRunnerTerminalLog = copyRunnerTerminalLog;
win.rerunLastRunnerCommand = rerunLastRunnerCommand;
win.setLastRunnerCommand = setLastRunnerCommand;
win.zoomGraph = zoomGraph;
win.resetGraphZoom = resetGraphZoom;
win.setGraphEdgeFilter = setGraphEdgeFilter;
win.setGraphViewMode = setGraphViewMode;
win.exportBlastGraph = exportBlastGraph;
win.loadGraph = loadGraph;
win.renderGraphSvg = renderGraphSvg;
win.inspectGraphNode = inspectGraphNode;
win.simulateGraphImpact = simulateGraphImpact;
win.runAffectedTestsUi = runAffectedTestsUi;
win.loadPulseAndSlices = loadPulseAndSlices;
win.refreshJobs = refreshJobs;
win.refreshAll = refreshAll;

win.zoomMermaidBox = (boxId: string, factor: number) => {
  panzoomBoxAction(boxId, factor);
  const svg = document.getElementById(boxId)?.querySelector('svg') as SVGElement | null;
  if (!svg) return;
  const cur = Number(svg.dataset.scale || '1');
  const next = factor === 1 ? 1 : Math.max(0.5, Math.min(2.8, Number((cur * factor).toFixed(2))));
  svg.dataset.scale = String(next);
};
win.toggleRoughSketchOnDiagram = toggleRoughSketchOnDiagram;
win.copyElementAsPngUi = copyElementAsPngUi;
win.celebrateGreenPassUi = celebrateGreenPassUi;
win.toggleAmbientParticlesUi = toggleAmbientParticlesUi;

win.openMermaidLightbox = (boxId: string) => {
  const srcSvg = document.getElementById(boxId)?.querySelector('svg');
  const canvas = document.getElementById('mermaidLightboxCanvas');
  const modal = document.getElementById('mermaidLightboxModal') as HTMLDialogElement | null;
  if (!srcSvg || !canvas || !modal) return;
  canvas.innerHTML = srcSvg.outerHTML;
  const cloned = canvas.querySelector('svg') as SVGElement | null;
  if (cloned) {
    cloned.dataset.scale = '1';
    cloned.style.transform = 'scale(1)';
  }
  safeShowModal(modal);
};

win.copyCompressedAiContext = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a repository first.');
  await withButtonLoading(btnEl || null, async () => {
    const res = await api(`/api/context-pack/${encodeURIComponent(state.selectedRepoId!)}?format=markdown`);
    if (res.error) return showToast('err', res.error);
    await navigator.clipboard.writeText(res.pack.content);
    showToast('ok', `Copied compressed AI context (${res.pack.fileCount} files, ~${res.pack.estimatedTokens} tokens).`);
  });
};

win.loadComplexityHotspotsUi = async (btnEl?: HTMLElement | null) => {
  const box = document.getElementById('mainAuditComplexityBox');
  if (!box) return;
  if (!state.selectedRepoId) {
    box.textContent = 'Select a repository first.';
    return;
  }
  const run = async () => {
    const res = await api(`/api/graph/${encodeURIComponent(state.selectedRepoId!)}/hotspots?limit=15`).catch(() => ({
      hotspots: []
    }));
    const list = (res.hotspots || []) as Array<{
      file: string;
      symbol?: string;
      name?: string;
      kind: string;
      lineStart: number;
      cyclomaticComplexity: number;
      cognitiveComplexity: number;
      lineCount: number;
      highComplexity?: boolean;
    }>;
    box.innerHTML =
      list.length === 0
        ? '<div class="muted">No indexed symbols yet. Run a scan first.</div>'
        : list
            .map(
              (h) => `
          <div class="list-item">
            <div class="finding-top">
              <strong class="mono">${escapeHtml(h.symbol || h.name || 'anonymous')} (${escapeHtml(h.kind)})</strong>
              <span class="row-gap">
                ${h.highComplexity ? '<span class="pill pill-danger">[High Complexity]</span>' : ''}
                <span class="pill pill-muted mono">CC ${h.cyclomaticComplexity} · Cog ${h.cognitiveComplexity} · ${h.lineCount}L</span>
              </span>
            </div>
            <div class="muted mono">${escapeHtml(h.file)}:${h.lineStart}</div>
          </div>`
            )
            .join('');
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.loadDeadCodeUi = async (btnEl?: HTMLElement | null) => {
  const box = document.getElementById('mainAuditDeadCodeBox');
  if (!box) return;
  if (!state.selectedRepoId) {
    box.textContent = 'Select a repository first.';
    return;
  }
  const run = async () => {
    const res = await api(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/dead-code`).catch((err) => ({
      error: String(err)
    }));
    if (res.error) {
      box.innerHTML = `<div class="muted">${escapeHtml(res.error)}</div>`;
      return;
    }
    const gs = res.groupedSummary || { unusedFilesCount: 0, deadExportsCount: 0, unusedDepsCount: 0 };
    const deadFiles = ((res.deadFiles || []) as Array<{ file: string; reason: string }>).slice(0, 12);
    const deadExports = ((res.deadExports || []) as Array<{ file: string; exportName: string; line: number }>).slice(0, 12);
    const unusedDeps = ((res.unusedDependencies || []) as Array<{ name: string; version: string }>).slice(0, 12);
    box.innerHTML = `
      <div class="row-gap" style="margin-bottom:8px">
        <span class="pill ${gs.unusedFilesCount ? 'pill-warn' : 'pill-ok'}">Unused Files: ${gs.unusedFilesCount}</span>
        <span class="pill ${gs.deadExportsCount ? 'pill-warn' : 'pill-ok'}">Dead Exports: ${gs.deadExportsCount}</span>
        <span class="pill ${gs.unusedDepsCount ? 'pill-warn' : 'pill-ok'}">Unused Deps: ${gs.unusedDepsCount}</span>
      </div>
      ${deadFiles.map((f) => `<div class="list-item"><strong class="mono">${escapeHtml(f.file)}</strong> <span class="muted">— ${escapeHtml(f.reason)}</span></div>`).join('')}
      ${deadExports.map((e) => `<div class="list-item"><code class="mono">${escapeHtml(e.exportName)}</code> <span class="muted">in ${escapeHtml(e.file)}:${e.line}</span></div>`).join('')}
      ${unusedDeps.map((d) => `<div class="list-item"><strong class="mono">${escapeHtml(d.name)}</strong> <span class="muted">(${escapeHtml(d.version)}) — unused in imports</span></div>`).join('')}
      ${deadFiles.length + deadExports.length + unusedDeps.length === 0 ? '<div class="muted" style="color:var(--green)">Zero unreachable files, dead exports, or unused dependencies!</div>' : ''}
    `;
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.testAstGrepPlaygroundUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a repository first.');
  const language = (document.getElementById('astPlaygroundLang') as HTMLSelectElement | null)?.value || 'typescript';
  const pattern = (document.getElementById('astPlaygroundPattern') as HTMLInputElement | null)?.value.trim() || '';
  const fix = (document.getElementById('astPlaygroundFix') as HTMLInputElement | null)?.value.trim() || undefined;
  const outEl = document.getElementById('astPlaygroundOut');
  if (!pattern) return showToast('err', 'Enter an ast-grep pattern first.');
  await withButtonLoading(btnEl || null, async () => {
    const res = await api(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/ast-rules/playground`, {
      method: 'POST',
      body: JSON.stringify({ language, pattern, fix })
    });
    if (res.error) {
      if (outEl) outEl.innerHTML = `<div style="color:var(--red)">${escapeHtml(res.error)}</div>`;
      return showToast('err', res.error);
    }
    const matches = (res.matches || []) as Array<{ file: string; line: number; matchedText: string; rewritePreview?: string }>;
    if (outEl) {
      outEl.innerHTML =
        matches.length === 0
          ? `<div class="muted">0 matches in ${res.scannedFiles || 0} file(s) for pattern <code>${escapeHtml(pattern)}</code>.</div>`
          : `<div class="muted" style="margin-bottom:6px">${matches.length} match(es) across ${res.scannedFiles || 0} file(s):</div>` +
            matches
              .slice(0, 25)
              .map(
                (m) => `
              <div class="list-item">
                <div class="finding-top"><span class="mono">${escapeHtml(m.file)}:${m.line}</span></div>
                <pre class="code-block" style="margin:4px 0">${escapeHtml(m.matchedText)}</pre>
                ${m.rewritePreview ? `<div class="muted mono">Suggested Fix -> ${escapeHtml(m.rewritePreview)}</div>` : ''}
              </div>`
              )
              .join('');
    }
  });
};

win.scanSecretHistoryUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a repository first.');
  const outEl = document.getElementById('secretHistoryOut');
  await withButtonLoading(btnEl || null, async () => {
    const res = await api(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/secrets/history`, {
      method: 'POST',
      body: JSON.stringify({ maxCommits: 30 })
    });
    if (res.error) {
      if (outEl) outEl.innerHTML = `<div style="color:var(--red)">${escapeHtml(res.error)}</div>`;
      return showToast('err', res.error);
    }
    const findings = (res.findings || []) as Array<{ commitSha: string; file: string; ruleId: string; provider: string; line: number; message: string }>;
    if (outEl) {
      outEl.innerHTML =
        findings.length === 0
          ? `<div class="muted" style="color:var(--green)">0 historical credential leaks across ${res.commitsScanned || 0} commits.</div>`
          : findings
              .slice(0, 25)
              .map(
                (f) => `<div class="list-item"><div class="finding-top"><strong>${escapeHtml(f.provider)} (${escapeHtml(f.ruleId)})</strong><span class="pill pill-danger mono">${escapeHtml(f.commitSha.slice(0, 7))}</span></div><div class="muted mono">${escapeHtml(f.file)}:${f.line || 1} — ${escapeHtml(f.message || '')}</div></div>`
              )
              .join('');
    }
    showToast(findings.length > 0 ? 'warn' : 'ok', `Secret Time-Machine scanned ${res.commitsScanned || 0} commits: ${findings.length} finding(s).`);
  });
};

win.switchTab = (tabName: string) => {
  win.closeAllDropdowns?.();
  document.querySelectorAll<HTMLElement>('#mainTabs .tab').forEach((tEl) => {
    const isTarget = tEl.dataset.tab === tabName;
    tEl.classList.toggle('active', isTarget);
    if (isTarget) tEl.querySelector('.tab-count-badge')?.classList.remove('has-unseen');
  });
  document.getElementById(`tabBadge-${tabName}`)?.classList.remove('has-unseen');
  document.querySelectorAll('.tab-content').forEach((c) => {
    const active = c.id === `tab-${tabName}`;
    c.classList.toggle('active', active);
    if (active) animateSurfaceEntrance(c as HTMLElement);
  });
  if (tabName === 'pullRequests') void loadPrTriageWorkspaceUi();
  if (tabName === 'securityPolicy') void initSecurityPolicyView();
  if (tabName === 'graph') void loadGraph();
  if (tabName === 'mainAudit') {
    void loadPulseAndSlices();
    void win.loadRepoGroups();
    void win.loadMainAuditPageRank();
    void win.loadComplexityHotspotsUi();
  }
  if (tabName === 'trends') void loadSecurityTrends();
  if (tabName === 'seoGeo') {
    renderSeoVitalsStudioShell();
    void loadSeoGeoHistoryUi();
  }
  if (tabName === 'docs') void win.selectDocSection(state.activeDocSection || 'architectureMd');
  if (tabName === 'rules') {
    void win.loadMemoryRules();
    void win.loadRulesTabData();
    void win.loadRepoAutomationUi?.();
    void loadRepoSchedulesUi();
    void win.loadCodePulseIgnoreUi?.();
    void loadRepoConstitutionUi();
  }
  if (tabName === 'bridge') {
    renderMcpConfigBox();
    void loadGuardrailHookStatusUi();
    void searchProjectBrainUi();
  }
  cockpitBus.emit('tab:changed', { tab: tabName });
};

document.querySelectorAll<HTMLElement>('#mainTabs .tab').forEach((btn) => {
  btn.onclick = () => win.switchTab(btn.dataset.tab || 'findings');
});

document.getElementById('addRepoBtn')?.addEventListener('click', () => void safeShowModal('repoModal'));

const authForm = document.getElementById('authModalForm');
if (authForm) {
  authForm.onsubmit = async (e) => {
    e.preventDefault();
    const tok = (document.getElementById('authTokenInput') as HTMLInputElement).value.trim();
    if (!tok) return;
    state.authToken = tok;
    localStorage.setItem('codepulse_auth_token', tok);
    (document.getElementById('authModal') as HTMLDialogElement).close();
    connectWs();
    await refreshAll();
    showToast('ok', 'Authenticated with access token.');
  };
}

function normalizeSettingsPaneId(rawPane: string): string {
  const aliases: Record<string, string> = {
    desktop: 'advanced',
    privacy: 'advanced',
    legal: 'credits',
    git: 'github',
    rules: 'scans',
    sounds: 'notifications'
  };
  return aliases[rawPane] || rawPane || 'general';
}

win.openSettingsModal = async (paneName = 'general') => {
  const resolvedPane = normalizeSettingsPaneId(paneName);
  safeShowModal('settingsModal');
  win.showSettingsPane(resolvedPane);
  await loadSettings();
  if (resolvedPane === 'advanced') await loadTelemetryPreview();
  if (resolvedPane === 'team') await loadEnterpriseTeamUi();
  if (resolvedPane === 'shortcuts') renderShortcutsSettingsUi();
  if (resolvedPane === 'credits') {
    await loadCreditsRegistryUi();
  }
};

win.showSettingsPane = (paneName: string) => {
  const resolvedPane = normalizeSettingsPaneId(paneName);
  document.querySelectorAll<HTMLElement>('#settingsNav .settings-nav-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.spane === resolvedPane);
  });
  document.querySelectorAll('.settings-pane').forEach((p) => {
    p.classList.toggle('hidden', p.id !== `spane-${resolvedPane}`);
  });
  if (resolvedPane === 'advanced') void loadTelemetryPreview();
  if (resolvedPane === 'team') void loadEnterpriseTeamUi();
  if (resolvedPane === 'shortcuts') renderShortcutsSettingsUi();
  if (resolvedPane === 'credits') {
    void loadCreditsRegistryUi();
  }
};

win.checkForUpdatesFromSettings = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const st = await api('/api/app/update-check', { method: 'POST', body: '{}' });
    renderUpdateState(st);
    const box = document.getElementById('settingsUpdateStatus');
    if (box) {
      const cleanNotes = sanitizeUpdateSummaryText(st.releaseNotes);
      box.textContent =
        st.status === 'available'
          ? `Update v${st.latestVersion} available! ${cleanNotes}`
          : `Status: ${st.status} (Current v${st.currentVersion || (state as { appVersion?: string }).appVersion || '3.4.1'})`;
    }
    showToast('info', `Update status: ${st.status}`);
  });
};

win.openCommandPalette = () => {
  safeShowModal('cmdPaletteModal', { focusSelector: '#cmdPaletteInput' });
  const inp = document.getElementById('cmdPaletteInput') as HTMLInputElement;
  inp.value = '';
  inp.focus();
  win.renderCommandPaletteResults();
};

win.renderCommandPaletteResults = () => {
  const q = ((document.getElementById('cmdPaletteInput') as HTMLInputElement).value || '').toLowerCase();
  const cachedJob =
    (state.selectedJobId && state.fullJobCache[state.selectedJobId]) || state.jobs.find((j) => j.id === state.selectedJobId);
  const findingItems = (cachedJob?.resultJson?.findings || []).slice(0, 25).map((f) => ({
    label: `Finding: ${f.title.slice(0, 64)}`,
    hint: `${f.severity.toUpperCase()} · ${f.file}:${f.line_start}`,
    run: () => void openSplitDiffModal(f.id)
  }));
  const astFileItems = Array.from(new Set(state.graphData.nodes.map((n) => n.file)))
    .slice(0, 20)
    .map((file) => ({
      label: `File: ${file}`,
      hint: 'Filter findings / Inspect AST',
      run: () => win.codepulseOpenFromDiagram(file)
    }));
  let recentLabels: string[] = [];
  try {
    recentLabels = JSON.parse(localStorage.getItem('codepulse_cmd_history') || '[]');
  } catch {
    recentLabels = [];
  }

  const allCommands = [
    { label: 'Run Full Spectrum Audit (All Engines)', hint: 'AST + ast-grep + oxlint + IaC + SAST + Debate', run: () => win.runAction('directory', 'comprehensive') },
    { label: 'Open SEO, GEO & Page Vitals Studio', hint: 'Ctrl+5 · Code Audit + Live Desktop/Mobile Vitals + Sitemap Crawl', run: () => win.switchTab('seoGeo') },
    { label: 'Scan Any Live Website URL (Vitals + AI Bots)', hint: 'Ctrl+Shift+L · LCP, CLS, TBT, 8-Bot Matrix', run: () => { win.switchTab('seoGeo'); setSeoStudioSubMode('live'); } },
    { label: 'Toggle Zen Focus Mode', hint: 'Ctrl+Shift+Z · Hide chrome', run: () => win.toggleZenMode() },
    { label: 'Toggle Left Sidebar', hint: 'Ctrl+B · Expand center workspace', run: () => win.toggleSidebar() },
    { label: 'Toggle AI Assistant Drawer', hint: 'Ctrl+L · Chat & Session Dials', run: () => win.toggleAiDrawer() },
    { label: 'CI Medic: Diagnose Failed PR Checks', hint: 'Inspect GitHub Actions workflow failure logs', run: () => win.openCiMedicModal() },
    { label: 'Open Saved Report (.md / .html / .sarif / .pdf)', hint: 'Ctrl+Shift+O · Offline Report Viewer', run: () => win.openSavedReportUi() },
    { label: 'Export Standalone Interactive HTML Report', hint: 'Zero-dependency .html audit report', run: () => void win.exportJobHtml(null, null) },
    { label: 'Detect Local Ollama / LM Studio Models', hint: 'Scan localhost:11434 & 1234', run: () => { void win.openSettingsModal('ai'); setTimeout(() => void detectLocalModelsUi(null), 150); } },
    { label: 'Export / Restore Workspace Backup (.json)', hint: 'Portable SQLite + Settings backup', run: () => void win.openSettingsModal('privacy') },
    { label: 'Diagnostics: Live Activity Log (Flight Recorder)', hint: 'Settings -> Advanced · SSE log stream, Copy & Diagnostic .zip', run: () => void win.openDiagnosticsDrawer() },
    { label: 'Toggle Live Runner Console (xterm.js)', hint: 'Bottom stdout/stderr drawer', run: () => toggleRunnerDrawer() },
    { label: 'Export CycloneDX SBOM', hint: 'Generate sbom.cdx.json', run: () => void exportSbomFromTrendsUi() },
    { label: 'Run Local Debate Review', hint: 'Scan local_uncommitted', run: () => win.runAction('local_uncommitted', 'debate') },
    { label: 'Open Security Trends Dashboard (30/90d)', hint: 'Apache ECharts Velocity & Hotspots', run: () => win.switchTab('trends') },
    { label: 'Scan Public Git / PR URL (+ Git URL)', hint: 'GitHub, GitLab, Bitbucket or owner/repo', run: () => win.openGitUrlModal() },
    { label: 'Draft PR Feedback (Selected Findings)', hint: 'Contributor Mode', run: () => win.openPrFeedbackModal() },
    { label: 'Contribute Verified Fix via Fork PR', hint: 'Contributor Mode', run: () => win.openContributePrModal() },
    { label: 'Open 30s Guided PR Walkthrough', hint: 'Architectural Story Order + @pierre/trees', run: () => { win.switchTab('findings'); void toggleWalkthroughMode(); } },
    { label: 'Run SEO & GEO AI Search Audit', hint: 'Mode: seo-geo', run: () => win.runAction('directory', 'seo-geo') },
    { label: 'Run Adversarial Security Scan', hint: 'Scan security & races', run: () => win.runAction('branch_diff', 'adversarial') },
    { label: 'Scan Main Branch (Full Audit)', hint: 'main_full + Pulse', run: () => win.runAction('main_full', 'comprehensive') },
    { label: 'Generate Living Architecture Docs', hint: 'ARCHITECTURE.md + Sequence + Clickable Mermaid', run: () => win.generateDocsAction() },
    { label: 'Open Preferences / Settings', hint: 'Ctrl+, · Privacy Firewall, Themes, AI', run: () => win.openSettingsModal('general') },
    { label: 'Re-run Guided Onboarding', hint: 'Step-by-step AI, GitHub & Repo wizard', run: () => win.openOnboardingWizard(0) },
    { label: 'Language: English', hint: 'LTR', run: () => setLanguage('en') },
    { label: 'Language: العربية (Arabic · Cairo)', hint: 'RTL', run: () => setLanguage('ar') },
    { label: 'Language: Español', hint: 'LTR', run: () => setLanguage('es') },
    { label: 'Language: Français', hint: 'LTR', run: () => setLanguage('fr') },
    ...THEMES_CATALOG.map((th) => ({ label: `Theme: ${th.label}`, hint: `Switch palette (${th.id})`, run: () => setTheme(th.id) })),
    { label: 'Open Pull Requests & Triage', hint: 'PR Inbox, Slash Commands & Rule Accuracy', run: () => win.switchTab('pullRequests') },
    { label: 'Open Security & Policy Radar', hint: 'Cross-Layer Oracle, RoPA PII, Migration Replay, Incidents & Tickets', run: () => win.switchTab('securityPolicy') },
    { label: 'Open Blast Radius Graph', hint: 'Tab: Graph, PageRank & Layer Boundaries', run: () => win.switchTab('graph') },
    { label: 'Open Main Audit & Pulse Score', hint: 'Tab: Main Audit', run: () => win.switchTab('mainAudit') },
    { label: 'Open Agent Bridge (/mcp)', hint: 'Tab: 57 MCP Tools & Resources', run: () => win.switchTab('bridge') },
    ...state.repos.map((r) => ({ label: `Select Repo: ${r.name}`, hint: r.localPath || `${r.githubOwner}/${r.githubRepo}`, run: () => win.selectRepo(r.id) })),
    ...findingItems,
    ...astFileItems
  ];

  const recentSet = new Set(recentLabels);
  let ordered: typeof allCommands;
  if (q.trim()) {
    const uf = new uFuzzy({ intraMode: 1 });
    const haystack = allCommands.map((c) => `${c.label} ${c.hint || ''}`);
    const [idxs, info, order] = uf.search(haystack, q.trim(), 0, 1e3);
    if (order && info) {
      ordered = order.map((oIdx) => allCommands[info.idx[oIdx]!]!).filter(Boolean);
    } else if (idxs && idxs.length > 0) {
      ordered = idxs.map((i) => allCommands[i]!).filter(Boolean);
    } else {
      ordered = allCommands.filter((c) => c.label.toLowerCase().includes(q) || (c.hint || '').toLowerCase().includes(q));
    }
  } else {
    ordered = [
      ...recentLabels
        .map((lbl) => allCommands.find((c) => c.label === lbl))
        .filter((x): x is (typeof allCommands)[number] => Boolean(x))
        .map((c) => ({ ...c, hint: `Recent · ${c.hint || ''}` })),
      ...allCommands.filter((c) => !recentSet.has(c.label))
    ];
  }

  win.__paletteActions = ordered;
  const box = document.getElementById('cmdPaletteResults');
  if (box) {
    box.innerHTML = ordered
      .slice(0, 14)
      .map((c, idx) => `<div class="list-item" onclick="execPaletteAction(${idx})"><div class="finding-top"><strong>${escapeHtml(c.label)}</strong><span class="muted mono">${escapeHtml(c.hint || '')}</span></div></div>`)
      .join('');
  }
  const semTimerWin = win as unknown as { __cpSemTimer?: ReturnType<typeof setTimeout>; __cpSemSeq?: number };
  if (semTimerWin.__cpSemTimer) clearTimeout(semTimerWin.__cpSemTimer);
  if (q.length >= 2 && state.selectedRepoId && box) {
    const seq = (semTimerWin.__cpSemSeq ?? 0) + 1;
    semTimerWin.__cpSemSeq = seq;
    const repoId = state.selectedRepoId;
    semTimerWin.__cpSemTimer = setTimeout(() => {
      void api<{ results?: Array<{ file: string; symbol: string; lineStart: number; similarity: number }> }>(
        `/api/repos/${encodeURIComponent(repoId)}/semantic-search?q=${encodeURIComponent(q)}&limit=5`
      )
        .then((res) => {
          if (semTimerWin.__cpSemSeq !== seq || !res.results?.length) return;
          const modal = document.getElementById('cmdPaletteModal') as HTMLDialogElement | null;
          if (!modal?.open) return;
          const baseLen = (win.__paletteActions as unknown[]).length;
          const semActions = res.results.map((hit) => ({
            label: `Semantic Symbol: ${hit.symbol || hit.file}`,
            hint: `${hit.file}:${hit.lineStart} · ${Math.round(hit.similarity * 100)}% match`,
            run: () => win.codepulseOpenFromDiagram(hit.file)
          }));
          win.__paletteActions = [...(win.__paletteActions as unknown[]), ...semActions];
          const extraHtml = semActions
            .map(
              (c, i) =>
                `<div class="list-item" onclick="execPaletteAction(${baseLen + i})"><div class="finding-top"><strong>${escapeHtml(c.label)}</strong><span class="muted mono">${escapeHtml(c.hint)}</span></div></div>`
            )
            .join('');
          box.insertAdjacentHTML('beforeend', extraHtml);
        })
        .catch(() => undefined);
    }, 120);
  }
};

win.execPaletteAction = (idx: number) => {
  const act = (win.__paletteActions || [])[idx] as { label?: string; run?: () => void } | undefined;
  if (act?.label) {
    try {
      const prev: string[] = JSON.parse(localStorage.getItem('codepulse_cmd_history') || '[]');
      const next = [act.label, ...prev.filter((l) => l !== act.label)].slice(0, 5);
      localStorage.setItem('codepulse_cmd_history', JSON.stringify(next));
    } catch {
      /* ignore localStorage quota errors */
    }
  }
  (document.getElementById('cmdPaletteModal') as HTMLDialogElement).close();
  if (act?.run) act.run();
};

win.checkUpdatesFromMenu = async () => {
  const curStatus = String(state.lastUpdateState?.status || '');
  if (curStatus === 'downloading') {
    document.getElementById('updateBanner')?.classList.remove('hidden');
    showToast('info', `Update v${String(state.lastUpdateState?.latestVersion || '')} is already downloading (${Number(state.lastUpdateState?.downloadPercent ?? 0)}%).`);
    return;
  }
  const st = await api('/api/app/update-check', { method: 'POST', body: '{}' });
  renderUpdateState(st);
  if (st.status === 'available') {
    showToast('info', `Update v${st.latestVersion} available!`);
  } else {
    showToast('ok', `CodePulse v${st.currentVersion || (state as { appVersion?: string }).appVersion || '3.4.1'} is up to date.`);
  }
};

win.openScanPrLauncherUi = () => {
  win.toggleScanConfigDrawer?.(true);
  const tSel = document.getElementById('launchTarget') as HTMLSelectElement | null;
  if (tSel) {
    tSel.value = 'pr';
    tSel.dispatchEvent(new Event('change'));
  }
};

win.openCompareModelsLauncherUi = () => {
  win.toggleScanConfigDrawer?.(true);
  win.toggleCompareModelsBar?.(true);
  document.getElementById('compareModelsBar')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
};
win.downloadAppUpdate = async () => {
  if (state.lastUpdateState?.status === 'downloading') return;
  renderUpdateState(await api('/api/app/update-download', { method: 'POST', body: '{}' }));
};
win.cancelAppUpdate = async () => {
  renderUpdateState(await api('/api/app/update-cancel', { method: 'POST', body: '{}' }));
};
win.installAppUpdate = async () => api('/api/app/update-install', { method: 'POST', body: '{}' });
win.openCachedInstallerUi = async () => {
  const launched = await win.codepulseDesktop?.openCachedInstaller?.().catch(() => false);
  if (!launched) showToast('warn', 'Cached installer file not found on disk — triggering fresh download.');
};
if (win.codepulseDesktop?.onUpdateStatus) {
  win.codepulseDesktop.onUpdateStatus((st: Record<string, unknown>) => renderUpdateState(st));
}

win.saveAndTestAi = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const provider = (document.getElementById('dialProvider') as HTMLSelectElement).value;
    const model = getSelectedModelValue('dialModel', 'dialCustomModel');
    const fastModel = (document.getElementById('dialFastModel') as HTMLInputElement | null)?.value.trim() || undefined;
    const baseUrl = (document.getElementById('dialBaseUrl') as HTMLInputElement | null)?.value.trim() || '';
    const apiKey = (document.getElementById('dialApiKey') as HTMLInputElement).value.trim() || undefined;
    const budget = Number((document.getElementById('dialBudgetWarn') as HTMLInputElement | null)?.value || 2);
    const temperature = Number((document.getElementById('dialTemperature') as HTMLInputElement | null)?.value || 0.15);
    const maxOutputTokens = Number((document.getElementById('dialMaxOutputTokens') as HTMLInputElement | null)?.value || 8192);
    const timeoutSec = Number((document.getElementById('settingsAiTimeoutSec') as HTMLInputElement | null)?.value || 90);
    const pollAck = Boolean((document.getElementById('settingsPollinationsAck') as HTMLInputElement | null)?.checked);

    if (provider === 'pollinations-free' && !pollAck) {
      showToast('err', 'Please check the Pollinations.ai privacy notice acknowledgement before enabling.');
      return;
    }

    const badge = document.getElementById('aiTestBadge');
    if (badge) { badge.textContent = 'Testing...'; badge.className = 'pill pill-accent'; }

    await api('/api/settings/secrets', { method: 'POST', body: JSON.stringify({ provider, model, baseUrl, apiKey }) });
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        tokenBudgetWarnUsd: budget,
        aiTimeoutSec: timeoutSec,
        pollinationsPrivacyAcknowledged: pollAck,
        ...(provider === 'pollinations-free' ? { privacyFirewall: true } : {})
      })
    });
    (document.getElementById('dialApiKey') as HTMLInputElement).value = '';

    const testRes = await api('/api/settings/test-ai', {
      method: 'POST',
      body: JSON.stringify({ provider, model, fastModel, baseUrl, apiKey, temperature, timeoutSec })
    });
    if (testRes.ok) {
      if (badge) { badge.textContent = `Connected ✓ (${testRes.latencyMs}ms)`; badge.className = 'pill pill-ok'; }
      showToast('ok', `Connected to ${provider}/${model} (${testRes.latencyMs}ms).`);
    } else {
      if (badge) { badge.textContent = 'Error'; badge.className = 'pill pill-danger'; }
      showToast('err', testRes.error || 'AI connection test failed');
    }
    await Promise.all([refreshHealth(), loadSettings(), refreshUniversalModelCatalogUi(null, true)]);
  });
};

let searchDebounceTimer: ReturnType<typeof setTimeout> | null = null;
win.debouncedRenderSelectedJob = () => {
  if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    void renderSelectedJob();
  }, 150);
};

win.markSettingsDirty = markSettingsDirty;
win.clearSettingsDirty = clearSettingsDirty;
win.applyAppearancePrefs = applyAppearancePrefs;
win.filterSettingsUi = filterSettingsUi;
win.resetSettingsSearchUi = resetSettingsSearchUi;
win.filterCodeSeoGeoCategory = filterCodeSeoGeoCategory;
win.openSeoGeoFromJob = async (focus: 'seo' | 'geo') => {
  win.switchTab('seoGeo');
  setSeoStudioSubMode('code');
  const job = state.selectedJobId ? state.fullJobCache[state.selectedJobId] || state.jobs.find((x) => x.id === state.selectedJobId) : undefined;
  if (job) {
    if (!job.resultJson && job.status === 'completed') {
      const fullRes = await api<{ job?: typeof job }>(`/api/jobs/${encodeURIComponent(job.id)}`).catch(() => ({ job: undefined }));
      if (fullRes.job) state.fullJobCache[job.id] = fullRes.job;
    }
    hydrateSeoGeoFromJob(state.fullJobCache[job.id] || job, focus);
  }
};
win.onSelectAiProfileInSettings = onSelectAiProfileInSettings;
win.vacuumStorageUi = vacuumStorageUi;
win.pruneStorageUi = pruneStorageUi;

win.onProviderSelectionChanged = (provId: string, modelId: string, customId: string, baseId?: string) => {
  const provEl = document.getElementById(provId) as HTMLSelectElement | null;
  if (provEl) provEl.dataset.desiredProvider = provEl.value;
  populateModelDropdown(provId, modelId, customId);
  const prov = provEl?.value || 'pollinations-free';
  togglePollinationsNoticeUi(prov);
  if (baseId) {
    const baseEl = document.getElementById(baseId) as HTMLInputElement | null;
    if (baseEl && !baseEl.value.trim()) {
      if (prov === 'ollama') baseEl.placeholder = 'http://127.0.0.1:11434';
      else if (prov === 'lmstudio') baseEl.placeholder = 'http://127.0.0.1:1234/v1';
      else if (prov === 'pollinations-free') baseEl.placeholder = 'https://text.pollinations.ai (Zero Key)';
      else baseEl.placeholder = 'Optional custom / proxy Base URL';
    }
  }
  if (provId === 'dialProvider') {
    void fetchLiveModelsForProviderUi(prov, { silent: true });
  }
  markSettingsDirty();
};

win.resetCurrentSettingsSection = () => {
  const activePane = document.querySelector<HTMLElement>('.settings-pane:not(.hidden)')?.id || 'spane-general';
  if (activePane === 'spane-general') {
    (document.getElementById('settingsUiScale') as HTMLSelectElement).value = '1';
    (document.getElementById('settingsUiDensity') as HTMLSelectElement).value = 'cozy';
    (document.getElementById('settingsReducedMotion') as HTMLInputElement).checked = false;
    (document.getElementById('settingsCheckUpdatesStartup') as HTMLInputElement).checked = true;
    applyAppearancePrefs();
  } else if (activePane === 'spane-scans') {
    (document.getElementById('settingsDiffFontSize') as HTMLInputElement).value = '13';
    (document.getElementById('settingsDiffTabSize') as HTMLSelectElement).value = '2';
    (document.getElementById('settingsDiffDefaultMode') as HTMLSelectElement).value = 'split';
    (document.getElementById('settingsDiffContextLines') as HTMLInputElement).value = '4';
    (document.getElementById('settingsDiffWordWrap') as HTMLInputElement).checked = false;
    (document.getElementById('settingsAutoExpandHigh') as HTMLInputElement).checked = false;
    (document.getElementById('settingsCollapseLow') as HTMLInputElement).checked = true;
    (document.getElementById('settingsAutoSwitchFindings') as HTMLInputElement).checked = false;
    (document.getElementById('settingsConfirmClearScans') as HTMLInputElement).checked = true;
    applyAppearancePrefs();
  } else if (activePane === 'spane-notifications') {
    (document.getElementById('settingsSoundFxEnabled') as HTMLInputElement).checked = true;
    (document.getElementById('settingsPushNotifications') as HTMLInputElement).checked = true;
    (document.getElementById('settingsSoundFxPreset') as HTMLSelectElement).value = 'chime';
    (document.getElementById('settingsSoundFxVolume') as HTMLInputElement).value = '65';
    (document.getElementById('settingsSoundFxFocusGuard') as HTMLInputElement).checked = false;
    (document.getElementById('settingsSoundMuteTour') as HTMLInputElement).checked = false;
    onSoundFxUiChanged();
  } else if (activePane === 'spane-advanced') {
    (document.getElementById('settingsCloseAction') as HTMLSelectElement).value = 'tray';
    (document.getElementById('settingsConcurrency') as HTMLInputElement).value = '4';
    (document.getElementById('settingsHwAccel') as HTMLInputElement).checked = true;
    (document.getElementById('settingsAutoCleanTemp') as HTMLInputElement).checked = true;
    (document.getElementById('settingsProxyUrl') as HTMLInputElement).value = '';
    (document.getElementById('settingsAiTimeoutSec') as HTMLInputElement).value = '90';
    (document.getElementById('settingsAirGapMode') as HTMLInputElement).checked = false;
    (document.getElementById('settingsPrivacyFirewall') as HTMLInputElement).checked = true;
  }
  markSettingsDirty(true);
  showToast('info', 'Restored active settings section to defaults.');
};

win.saveAiProfileUi = async (btnEl?: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const provider = (document.getElementById('dialProvider') as HTMLSelectElement).value;
    const model = getSelectedModelValue('dialModel', 'dialCustomModel');
    const nameInput = (document.getElementById('dialProfileName') as HTMLInputElement | null)?.value.trim();
    const existingId = (document.getElementById('aiProfileSelect') as HTMLSelectElement | null)?.value || '';
    const name = nameInput || `${provider} (${model})`;
    const pollAck = Boolean((document.getElementById('settingsPollinationsAck') as HTMLInputElement | null)?.checked);
    if (provider === 'pollinations-free' && !pollAck) {
      return showToast('err', 'Please acknowledge the Pollinations.ai public inference notice first.');
    }
    const res = await api<{
      ok?: boolean;
      error?: string;
      profiles?: typeof state.aiProfiles;
      activeProfileId?: string;
    }>('/api/ai/profiles', {
      method: 'POST',
      body: JSON.stringify({
        ...(existingId && !nameInput ? { id: existingId } : {}),
        name,
        provider,
        model,
        fastModel: (document.getElementById('dialFastModel') as HTMLInputElement | null)?.value.trim() || undefined,
        baseUrl: (document.getElementById('dialBaseUrl') as HTMLInputElement | null)?.value.trim() || '',
        temperature: Number((document.getElementById('dialTemperature') as HTMLInputElement | null)?.value || 0.15),
        maxOutputTokens: Number((document.getElementById('dialMaxOutputTokens') as HTMLInputElement | null)?.value || 8192),
        timeoutSec: Number((document.getElementById('settingsAiTimeoutSec') as HTMLInputElement | null)?.value || 90),
        privacyFirewall: (document.getElementById('settingsPrivacyFirewall') as HTMLInputElement | null)?.checked !== false,
        apiKey: (document.getElementById('dialApiKey') as HTMLInputElement | null)?.value.trim() || undefined,
        customHeadersJson: (document.getElementById('dialCustomHeaders') as HTMLInputElement | null)?.value.trim() || undefined,
        activate: true
      })
    });
    if (res.error) return showToast('err', res.error);
    state.aiProfiles = res.profiles || [];
    state.activeProfileId = res.activeProfileId || '';
    (document.getElementById('dialApiKey') as HTMLInputElement).value = '';
    renderAiProfileSelectors();
    await Promise.all([refreshHealth(), loadSettings(), refreshUniversalModelCatalogUi(null, true)]);
    showToast('ok', `Saved & activated AI profile "${name}".`);
  });
};

win.cloneAiProfileUi = () => {
  const curName = (document.getElementById('dialProfileName') as HTMLInputElement | null)?.value.trim() || 'Custom Profile';
  const sel = document.getElementById('aiProfileSelect') as HTMLSelectElement | null;
  if (sel) sel.value = '';
  const nameEl = document.getElementById('dialProfileName') as HTMLInputElement | null;
  if (nameEl) nameEl.value = `${curName} Copy`;
  showToast('info', 'Ready to clone — edit settings and click Save Named Profile.');
};

win.activateAiProfileUi = async (profileId: string, btnEl?: HTMLElement | null) => {
  if (!profileId) {
    void win.refreshPreFlightEstimate();
    return;
  }
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ ok?: boolean; error?: string }>(`/api/ai/profiles/${encodeURIComponent(profileId)}/activate`, {
      method: 'POST',
      body: '{}'
    });
    if (res.error) return showToast('err', res.error);
    await Promise.all([refreshHealth(), loadSettings()]);
    await win.refreshPreFlightEstimate();
    showToast('ok', 'Switched active AI profile.');
  });
};

win.onLauncherVerifierChanged = async () => {
  markSettingsDirty();
  await win.refreshPreFlightEstimate();
};

win.deleteAiProfileUi = async (btnEl?: HTMLElement | null, profileIdOverride?: string) => {
  const id = (profileIdOverride || (document.getElementById('aiProfileSelect') as HTMLSelectElement | null)?.value || '').trim();
  if (!id) return showToast('info', 'Select a named profile first.');
  const target = state.aiProfiles.find((p) => p.id === id);
  const ok = await safeConfirmDialog(
    `Delete saved AI profile "${target?.name || id}" and remove its stored profile key?`,
    { title: 'Delete AI Profile', confirmText: 'Delete Profile', danger: true }
  );
  if (!ok) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ profiles?: typeof state.aiProfiles; activeProfileId?: string; error?: string }>(
      `/api/ai/profiles/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    );
    if (res.error) return showToast('err', res.error);
    state.aiProfiles = res.profiles || [];
    state.activeProfileId = res.activeProfileId || '';
    renderAiProfileSelectors();
    await Promise.all([refreshHealth(), loadSettings(), refreshUniversalModelCatalogUi(null, false)]);
    showToast('ok', `Deleted AI profile "${target?.name || id}".`);
  });
};

win.openCveModal = async (cveId: string) => {
  const dlg = document.getElementById('cveDetailModal') as HTMLDialogElement | null;
  const titleEl = document.getElementById('cveModalTitle');
  const bodyEl = document.getElementById('cveModalBody');
  if (!dlg || !bodyEl) return;
  if (titleEl) titleEl.textContent = `Authoritative CVE Record — ${cveId}`;
  bodyEl.innerHTML = '<div class="muted">Querying CVE.org Official Registry (24h cached)...</div>';
  safeShowModal(dlg);
  try {
    const res = await api<{
      record?: {
        cveId: string;
        state: string;
        description: string;
        cwes: string[];
        cvssScore?: number;
        cvssVector?: string;
        references: string[];
        cached?: boolean;
      };
      error?: string;
    }>(`/api/threat-intel/cve/${encodeURIComponent(cveId)}`);
    if (!res.record) {
      bodyEl.innerHTML = `<div class="banner warn-banner">${escapeHtml(res.error || 'Record unavailable.')}</div>`;
      return;
    }
    const r = res.record;
    bodyEl.innerHTML = `
      <div class="row-gap">
        <span class="pill pill-accent">${escapeHtml(r.cveId)}</span>
        <span class="pill pill-muted">${escapeHtml(r.state)}</span>
        ${typeof r.cvssScore === 'number' ? `<span class="pill ${r.cvssScore >= 7 ? 'pill-danger' : 'pill-warn'}">CVSS ${r.cvssScore}</span>` : ''}
        ${r.cwes.map((c) => `<span class="pill pill-muted">${escapeHtml(c)}</span>`).join('')}
      </div>
      ${r.cvssVector ? `<div class="muted mono" style="font-size:11px">${escapeHtml(r.cvssVector)}</div>` : ''}
      <p style="margin:6px 0">${escapeHtml(r.description)}</p>
      <div class="form-stack" style="gap:4px">
        <strong style="font-size:12px">Official References (${r.references.length})</strong>
        ${r.references
          .slice(0, 8)
          .map((u) => `<a class="mono" style="font-size:11px" href="${escapeHtml(u)}" onclick="openExternalDoc(event, this.href)">${escapeHtml(u)}</a>`)
          .join('')}
      </div>`;
  } catch (err) {
    bodyEl.innerHTML = `<div class="banner warn-banner">${escapeHtml((err as Error).message)}</div>`;
  }
};

win.openGithubConnectModal = () => void safeShowModal('githubConnectModal');
win.showGhTab = (tabName: string, btn: HTMLElement) => {
  btn.parentElement?.querySelectorAll('.tab').forEach((tEl) => tEl.classList.remove('active'));
  btn.classList.add('active');
  ['device', 'pat', 'cli', 'app'].forEach((name) => {
    document.getElementById(`ghTab-${name}`)?.classList.toggle('hidden', name !== tabName);
  });
};

const onDeviceSuccess = async () => { await Promise.all([refreshHealth(), loadSettings(), win.loadGithubRepos()]); };
win.checkDeviceAuthorizationNow = async (containerId: string, btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => { await pollDeviceOnce(containerId, onDeviceSuccess); });
};

win.startDeviceFlow = async (containerId: string, btnEl: HTMLElement | null) => {
  stopDevicePolling();
  const run = async () => {
    const box = document.getElementById(containerId);
    if (!box) return;
    box.classList.remove('hidden');
    box.innerHTML = '<div class="muted">Requesting GitHub Device Code...</div>';
    const res = await api('/api/github/device/start', { method: 'POST', body: '{}' });
    if (res.error) { box.innerHTML = `<div style="color:var(--red)">${escapeHtml(res.error)}</div>`; return showToast('err', res.error); }

    state.deviceSession = { sessionId: res.sessionId, interval: res.interval || 5 };
    box.innerHTML = `<div>Enter this code on GitHub:</div><div class="device-code-big">${escapeHtml(res.userCode)}</div><div class="row-gap"><button type="button" class="btn btn-sm btn-secondary" onclick="copyText('${escapeHtml(res.userCode)}', 'Device code copied')">Copy Code</button><a class="btn btn-sm btn-primary" href="${escapeHtml(res.verificationUri)}" target="_blank" rel="noreferrer">Open GitHub Device Page</a><button type="button" class="btn btn-sm btn-secondary" onclick="checkDeviceAuthorizationNow('${containerId}', this)">I Authorized — Check Now</button></div><div id="${containerId}-status" class="muted" style="margin-top:8px">Waiting for authorization...</div>`;

    if (win.codepulseDesktop?.openExternal) win.codepulseDesktop.openExternal(res.verificationUri);
    else window.open(res.verificationUri, '_blank', 'noopener');

    state.devicePollActive = true;
    const loop = async () => {
      if (!state.devicePollActive) return;
      const delayMs = Math.max((state.deviceSession?.interval || 5) + 1, 6) * 1000;
      state.devicePollTimer = setTimeout(async () => {
        if (!state.devicePollActive) return;
        const done = await pollDeviceOnce(containerId, onDeviceSuccess);
        if (!done && state.devicePollActive) void loop();
      }, delayMs);
    };
    void loop();
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.savePatFromInput = async (inputId: string, btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const inp = document.getElementById(inputId) as HTMLInputElement;
    const token = inp.value.trim();
    if (!token) return showToast('err', 'Paste a GitHub PAT first.');
    await api('/api/settings/secrets', { method: 'POST', body: JSON.stringify({ githubToken: token }) });
    inp.value = '';
    state.onboardingState.steps.github = 'done';
    void persistOnboardingState();
    showToast('ok', 'GitHub token saved securely locally.');
    await Promise.all([refreshHealth(), loadSettings(), win.loadGithubRepos()]);
  });
};

win.saveManualGithubAppFromModal = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const appId = (document.getElementById('modalGhAppId') as HTMLInputElement | null)?.value?.trim() || '';
    const slug = (document.getElementById('modalGhAppSlug') as HTMLInputElement | null)?.value?.trim() || '';
    const pemEl = document.getElementById('modalGhAppPem') as HTMLTextAreaElement | null;
    const whEl = document.getElementById('modalGhAppWebhookSecret') as HTMLInputElement | null;
    const pem = pemEl?.value?.trim() || '';
    const wh = whEl?.value?.trim() || '';
    if (!appId || !pem) {
      return showToast('err', 'Both GitHub App ID and Private Key (.pem) are required.');
    }
    const res = await api('/api/settings/secrets', {
      method: 'POST',
      body: JSON.stringify({
        githubAppId: appId,
        githubAppPrivateKey: pem,
        githubWebhookSecret: wh || undefined,
        githubAppSlug: slug || undefined
      })
    });
    if (res?.error) return showToast('err', res.error);
    if (pemEl) pemEl.value = '';
    if (whEl) whEl.value = '';
    state.onboardingState.steps.github = 'done';
    void persistOnboardingState();
    showToast('ok', 'GitHub App credentials encrypted/saved locally.');
    await Promise.all([refreshHealth(), loadSettings()]);
  });
};

const WIZ_STEP_KEYS = ['welcome', 'ai', 'github', 'target', 'privacy', 'tour'] as const;
const WIZ_TRACKED_KEYS = ['ai', 'github', 'target', 'privacy', 'tour'] as const;

async function persistOnboardingState(extra: Record<string, unknown> = {}): Promise<void> {
  await api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ onboardingState: state.onboardingState, ...extra })
  }).catch(() => undefined);
  renderOnboardingResumePill();
  updateWizardProgressUi();
}

function renderOnboardingResumePill(): void {
  const pill = document.getElementById('onboardingResumePill');
  const txt = document.getElementById('onboardingResumeText');
  if (!pill || !txt) return;
  const doneCount = WIZ_TRACKED_KEYS.filter((k) => state.onboardingState.steps[k] === 'done').length;
  const hide = Boolean(state.onboardingState.completed || state.onboardingState.pillDismissed);
  pill.classList.toggle('hidden', hide);
  txt.textContent = t('wizResumePillCount', { done: doneCount, total: WIZ_TRACKED_KEYS.length }) || `Setup ${doneCount}/5 · Resume ▸`;
}

function updateWizardProgressUi(): void {
  const idx = state.onboardingState.currentStep || 0;
  const prog = document.getElementById('wizProgressText');
  if (prog) {
    const stepLabels = ['Welcome', 'AI Engine', 'Git Hosting', 'First Target', 'Privacy', 'Quick Tour'];
    prog.textContent = `Step ${idx + 1} of 6 · ${stepLabels[idx] || ''}`;
  }
  WIZ_TRACKED_KEYS.forEach((key, offset) => {
    const tabEl = document.getElementById(`wizTab${offset + 1}`);
    if (!tabEl) return;
    const st = state.onboardingState.steps[key];
    tabEl.classList.toggle('wiz-done', st === 'done');
    tabEl.classList.toggle('wiz-skipped', st === 'skipped');
  });
}

win.openOnboardingWizard = (stepIdx = 0) => {
  state.onboardingState.pillDismissed = false;
  win.showWizardStep(stepIdx);
  void loadTelemetryPreview();
  safeShowModal('onboardingModal');
  if (stepIdx === 3) void win.loadGithubRepos();
};

win.showWizardStep = (idx: number) => {
  const clamped = Math.max(0, Math.min(5, Number(idx) || 0));
  state.onboardingState.currentStep = clamped;
  WIZ_STEP_KEYS.forEach((_, i) => {
    document.getElementById(`wizTab${i}`)?.classList.toggle('active', i === clamped);
    document.getElementById(`wizStep${i}`)?.classList.toggle('hidden', i !== clamped);
  });
  updateWizardProgressUi();
  if (clamped === 3 && state.githubRepos.length === 0) void win.loadGithubRepos();
  if (clamped === 4) void loadTelemetryPreview();
};

win.markWizardStepAndGo = async (currentIdx: number, status: 'done' | 'skipped', nextIdx: number) => {
  const key = WIZ_TRACKED_KEYS[currentIdx - 1];
  if (key) state.onboardingState.steps[key] = status;
  win.showWizardStep(nextIdx);
  await persistOnboardingState();
};

win.skipCurrentOnboardingStep = async (currentIdx: number, nextIdx: number) => {
  const key = WIZ_TRACKED_KEYS[currentIdx - 1];
  if (key && state.onboardingState.steps[key] !== 'done') {
    state.onboardingState.steps[key] = 'skipped';
  }
  win.showWizardStep(nextIdx);
  showToast('info', 'Step skipped — you can finish it anytime from Settings or the sidebar pill.', 2200);
  await persistOnboardingState();
};

win.finishOnboardingLater = async () => {
  state.onboardingState.deferred = true;
  state.onboardingState.pillDismissed = false;
  (document.getElementById('onboardingModal') as HTMLDialogElement | null)?.close();
  await persistOnboardingState();
  showToast('info', 'Setup paused — resume anytime via the sidebar pill or Settings.');
};

win.resumeOnboardingSetup = () => {
  const firstPendingIdx = WIZ_TRACKED_KEYS.findIndex((k) => state.onboardingState.steps[k] === 'pending');
  win.openOnboardingWizard(firstPendingIdx >= 0 ? firstPendingIdx + 1 : 0);
};

win.dismissOnboardingPill = async () => {
  state.onboardingState.pillDismissed = true;
  await persistOnboardingState();
};

win.detectLocalModelsFromWizard = async (btnEl?: HTMLElement | null) => {
  await detectLocalModelsUi(btnEl);
  const provSel = document.getElementById('dialProvider') as HTMLSelectElement | null;
  const wizProv = document.getElementById('wizProvider') as HTMLSelectElement | null;
  const statusEl = document.getElementById('wizAiStatus');
  if (provSel && wizProv && (provSel.value === 'ollama' || provSel.value === 'openai-compatible')) {
    wizProv.value = provSel.value;
    const dialModel = getSelectedModelValue('dialModel', 'dialCustomModel');
    populateModelDropdown('wizProvider', 'wizModel', 'wizCustomModel', dialModel);
    if (statusEl) statusEl.innerHTML = `<span style="color:var(--green)">Local runtime pre-selected (${escapeHtml(provSel.value)}). Click Save &amp; Test Connection →</span>`;
  } else if (statusEl) {
    statusEl.textContent = 'No local Ollama (11434) or LM Studio (1234) server running yet.';
  }
};

win.startLiveUrlFromOnboarding = () => {
  state.onboardingState.steps.target = 'done';
  state.onboardingState.deferred = true;
  (document.getElementById('onboardingModal') as HTMLDialogElement | null)?.close();
  void persistOnboardingState();
  win.switchTab('seoGeo');
  setSeoStudioSubMode('live');
  document.getElementById('seoLiveUrlInput')?.focus();
};

win.wizardSaveAndTestAi = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const provider = (document.getElementById('wizProvider') as HTMLSelectElement).value;
    const model = getSelectedModelValue('wizModel', 'wizCustomModel');
    const apiKey = (document.getElementById('wizApiKey') as HTMLInputElement).value.trim() || undefined;
    const statusEl = document.getElementById('wizAiStatus');
    if (statusEl) statusEl.textContent = 'Saving & testing connection...';
    await api('/api/settings/secrets', { method: 'POST', body: JSON.stringify({ provider, model, apiKey }) });
    const testRes = await api('/api/settings/test-ai', { method: 'POST', body: JSON.stringify({ provider, model }) });
    if (testRes.ok) {
      if (statusEl) statusEl.innerHTML = `<span style="color:var(--green)">Connected ✓ (${testRes.latencyMs}ms)</span>`;
      state.onboardingState.steps.ai = 'done';
      await persistOnboardingState();
      showToast('ok', `AI Connected (${testRes.latencyMs}ms).`);
      await Promise.all([refreshHealth(), loadSettings()]);
      win.showWizardStep(2);
    } else {
      if (statusEl) statusEl.innerHTML = `<span style="color:var(--red)">${escapeHtml(testRes.error || 'Failed')}</span>`;
      showToast('err', testRes.error || 'AI connection failed');
    }
  });
};

win.finishOnboardingConsent = async (btnEl: HTMLElement | null) => {
  if (!(document.getElementById('wizAcceptTerms') as HTMLInputElement | null)?.checked) {
    return showToast('err', 'Please accept Terms of Service & Privacy Policy to continue.');
  }
  await withButtonLoading(btnEl, async () => {
    const optIn = Boolean((document.getElementById('wizTelemetryOptIn') as HTMLInputElement | null)?.checked);
    state.onboardingState.steps.privacy = 'done';
    await persistOnboardingState({ telemetryOptIn: optIn, consentCompleted: true });
    await loadSettings();
    win.showWizardStep(5);
  });
};

win.completeOnboardingTour = async (btnEl?: HTMLElement | null, launchSpotlight = false) => {
  await withButtonLoading(btnEl ?? null, async () => {
    state.onboardingState.steps.tour = 'done';
    state.onboardingState.completed = true;
    state.onboardingState.deferred = false;
    await persistOnboardingState({ consentCompleted: true });
    (document.getElementById('onboardingModal') as HTMLDialogElement | null)?.close();
    showToast('ok', 'CodePulse setup complete! Workspace ready.');
    await loadSettings();
    if (launchSpotlight) startSpotlightTour(0);
  });
};

win.loadGithubRepos = async (btnEl?: HTMLElement | null) => {
  const run = async () => {
    const box = document.getElementById('wizRepoResults');
    if (!box) return;
    box.innerHTML = '<div class="muted">Loading accessible public & private repos...</div>';
    const res = await api('/api/github/repos');
    if (res.error) { box.innerHTML = `<div class="muted">${escapeHtml(res.error)}</div>`; return; }
    state.githubRepos = res.repos || [];
    if (state.githubRepos.length === 0) {
      box.innerHTML = `<div class="card"><div class="muted" style="margin-bottom:8px">No repositories accessible to CodePulsebot yet.</div><div class="row-gap"><a class="btn btn-sm btn-primary" href="https://github.com/apps/codepulsebot/installations/new" target="_blank" rel="noreferrer">Install CodePulsebot on Your Repos</a><button type="button" class="btn btn-sm btn-secondary" onclick="loadGithubRepos(this)">Refresh Repos</button></div></div>`;
      return;
    }
    win.filterGithubRepos();
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.filterGithubRepos = () => {
  const q = ((document.getElementById('wizRepoSearch') as HTMLInputElement).value || '').toLowerCase();
  const box = document.getElementById('wizRepoResults');
  if (!box) return;
  const filtered = state.githubRepos.filter((r) => r.fullName.toLowerCase().includes(q));
  box.innerHTML =
    filtered.length === 0
      ? '<div class="muted">No matching repositories found.</div>'
      : filtered
          .slice(0, 40)
          .map((r) => `<div class="list-item" onclick="connectGithubRepo('${escapeHtml(r.owner)}','${escapeHtml(r.name)}','${escapeHtml(r.defaultBranch)}')"><div class="finding-top"><strong>${escapeHtml(r.fullName)}</strong><span class="pill pill-muted">${r.private ? 'Private' : 'Public'}</span></div><div class="muted">${escapeHtml(r.description || r.defaultBranch)}</div></div>`)
          .join('');
};

win.connectGithubRepo = async (owner: string, name: string, defaultBranch: string) => {
  const res = await api('/api/repos', { method: 'POST', body: JSON.stringify({ name: `${owner}/${name}`, githubOwner: owner, githubRepo: name, defaultBranch }) });
  if (res.repo) {
    state.selectedRepoId = res.repo.id;
    state.onboardingState.steps.target = 'done';
    void persistOnboardingState();
    showToast('ok', `Connected ${owner}/${name}`);
    win.showWizardStep(4);
    await refreshAll();
  }
};

win.pickNativeFolderAndConnect = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const folder = win.codepulseDesktop?.pickLocalFolder
      ? await win.codepulseDesktop.pickLocalFolder()
      : (await api('/api/desktop/pick-folder', { method: 'POST', body: '{}' })).folder;
    if (!folder) return;
    const res = await api('/api/repos', { method: 'POST', body: JSON.stringify({ localPath: folder }) });
    if (res.repo) {
      state.selectedRepoId = res.repo.id;
      state.onboardingState.steps.target = 'done';
      void persistOnboardingState();
      showToast('ok', `Connected ${res.repo.name}`);
      win.showWizardStep(4);
      await refreshAll();
    }
  });
};

win.browseLocalPathIntoModal = async () => {
  const folder = win.codepulseDesktop?.pickLocalFolder
    ? await win.codepulseDesktop.pickLocalFolder()
    : (await api('/api/desktop/pick-folder', { method: 'POST', body: '{}' })).folder;
  if (folder) (document.getElementById('modalLocalPath') as HTMLInputElement).value = folder;
};

win.onLaunchTargetChange = () => {
  const tgt = (document.getElementById('launchTarget') as HTMLSelectElement).value;
  const isPr = tgt === 'pr';
  document.getElementById('launchPrWrap')?.classList.toggle('hidden', !isPr);
  document.getElementById('launchPrScopeWrap')?.classList.toggle('hidden', !isPr);
  const scopeVal = (document.getElementById('launchPrScope') as HTMLSelectElement | null)?.value || 'auto_incremental';
  document.getElementById('launchPrCommitWrap')?.classList.toggle('hidden', !isPr || scopeVal !== 'single_commit');
  document.getElementById('launchDirWrap')?.classList.toggle('hidden', tgt !== 'directory');
  const cb = document.getElementById('launchPostGh') as HTMLInputElement | null;
  if (isPr && cb) cb.checked = true;
  syncLaunchPostGhVisibility();
  if (isPr) void win.loadPrCommitsForLauncher?.();
  void win.refreshPreFlightEstimate();
};

win.onLaunchPrSelected = () => {
  void win.loadPrCommitsForLauncher?.();
  void win.refreshPreFlightEstimate();
};

win.onLaunchPrScopeChanged = () => {
  const tgt = (document.getElementById('launchTarget') as HTMLSelectElement | null)?.value || 'local_uncommitted';
  const scopeVal = (document.getElementById('launchPrScope') as HTMLSelectElement | null)?.value || 'auto_incremental';
  document.getElementById('launchPrCommitWrap')?.classList.toggle('hidden', tgt !== 'pr' || scopeVal !== 'single_commit');
};

win.loadPrCommitsForLauncher = async () => {
  const commitSel = document.getElementById('launchPrCommitSelect') as HTMLSelectElement | null;
  const deltaBadge = document.getElementById('launchPrDeltaBadge');
  const prSel = document.getElementById('launchPrSelect') as HTMLSelectElement | null;
  const repo = state.repos.find((r) => r.id === state.selectedRepoId);
  const prNum = prSel?.value ? Number(prSel.value) : 0;
  if (!commitSel || !repo?.githubOwner || !repo?.githubRepo || !prNum) {
    if (commitSel) {
      commitSel.innerHTML = '<option value="">Select a PR first...</option>';
      syncCustomSelectFace(commitSel);
    }
    if (deltaBadge) deltaBadge.classList.add('hidden');
    return;
  }
  commitSel.innerHTML = '<option value="">Loading commits (newest first)...</option>';
  syncCustomSelectFace(commitSel);
  const res = await api<{
    commits?: Array<{
      sha: string;
      shortSha: string;
      message: string;
      authorLogin: string;
      isLatest: boolean;
      isReviewedCheckpoint: boolean;
    }>;
    checkpoint?: {
      shortSha: string;
      newCommitsCount: number | null;
      rebasedSinceCheckpoint?: boolean;
    } | null;
    error?: string;
  }>(
    `/api/github/repos/${encodeURIComponent(repo.githubOwner)}/${encodeURIComponent(repo.githubRepo)}/pulls/${prNum}/commits?repoId=${encodeURIComponent(repo.id)}`
  ).catch(() => ({ commits: [], checkpoint: null, error: 'Failed to load commits' }));

  const commits = res.commits || [];
  if (commits.length === 0) {
    commitSel.innerHTML = '<option value="">No commits found</option>';
  } else {
    commitSel.innerHTML = commits
      .map((c) => {
        const tags = [c.isLatest ? '(Latest)' : '', c.isReviewedCheckpoint ? '(Reviewed)' : ''].filter(Boolean).join(' ');
        const msg = c.message.length > 52 ? `${c.message.slice(0, 52)}...` : c.message;
        return `<option value="${escapeHtml(c.sha)}">${escapeHtml(c.shortSha)} ${tags ? `${escapeHtml(tags)} · ` : ''}${escapeHtml(msg)} (@${escapeHtml(c.authorLogin)})</option>`;
      })
      .join('');
  }
  syncCustomSelectFace(commitSel);

  if (deltaBadge) {
    if (res.checkpoint) {
      deltaBadge.classList.remove('hidden');
      if (res.checkpoint.rebasedSinceCheckpoint) {
        deltaBadge.textContent = `Rebased since ${res.checkpoint.shortSha} · Full PR fallback`;
      } else if (typeof res.checkpoint.newCommitsCount === 'number') {
        deltaBadge.textContent = `${res.checkpoint.newCommitsCount} new commit(s) since ${res.checkpoint.shortSha}`;
      } else {
        deltaBadge.textContent = `Last reviewed at ${res.checkpoint.shortSha}`;
      }
    } else {
      deltaBadge.classList.remove('hidden');
      deltaBadge.textContent = 'First scan · runs Full PR';
    }
  }
};

win.toggleAutoReviewPrsUi = async (btnEl?: HTMLElement | null) => {
  const primaryBtn = document.getElementById('autoReviewPrToggleBtn') as HTMLButtonElement | null;
  const menuBtn = document.getElementById('menuAutoReviewPrBtn') as HTMLButtonElement | null;
  const cur = primaryBtn ? primaryBtn.classList.contains('is-on') : (btnEl?.classList.contains('is-on') ?? false);
  const next = !cur;
  if (primaryBtn) primaryBtn.disabled = true;
  if (menuBtn) menuBtn.disabled = true;
  try {
    const res = await api<{ error?: string }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({ autoScanOpenPrsOnPoll: next })
    });
    if (res.error) return showToast('err', res.error);
    syncAutoReviewPrToggleBtn(next);
    const chk = document.getElementById('settingsAutoScanPrs') as HTMLInputElement | null;
    if (chk) chk.checked = next;
    showToast('ok', next ? 'Auto-Review PRs turned ON.' : 'Auto-Review PRs turned OFF.');
  } finally {
    if (primaryBtn) primaryBtn.disabled = false;
    if (menuBtn) menuBtn.disabled = false;
  }
};

win.onQuickAiProviderChanged = onQuickAiProviderChanged;

win.saveQuickAiModelUi = async (btnEl?: HTMLElement | null) => {
  const provider = (document.getElementById('quickAiProvider') as HTMLSelectElement | null)?.value || 'gemini';
  const model = (document.getElementById('quickAiModel') as HTMLSelectElement | null)?.value || '';
  const apiKey = (document.getElementById('quickAiApiKey') as HTMLInputElement | null)?.value.trim() || '';
  const customName = (document.getElementById('quickAiName') as HTMLInputElement | null)?.value.trim() || '';
  const name = customName || `${provider} (${model})`;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ profiles?: typeof state.aiProfiles; activeProfileId?: string; error?: string }>('/api/ai/profiles', {
      method: 'POST',
      body: JSON.stringify({
        name,
        provider,
        model,
        ...(apiKey ? { apiKey } : {}),
        activate: true
      })
    });
    if (res.error) return showToast('err', res.error);
    state.aiProfiles = res.profiles || state.aiProfiles;
    state.activeProfileId = res.activeProfileId || state.activeProfileId;
    renderAiProfileSelectors();
    const keyEl = document.getElementById('quickAiApiKey') as HTMLInputElement | null;
    if (keyEl) keyEl.value = '';
    const nameEl = document.getElementById('quickAiName') as HTMLInputElement | null;
    if (nameEl) nameEl.value = '';
    await Promise.all([refreshHealth(), loadSettings()]);
    showToast('ok', `Saved & activated "${name}".`);
  });
};

win.toggleCompareModelsBar = (force?: boolean) => {
  const bar = document.getElementById('compareModelsBar');
  if (!bar) return;
  const nextOpen = force !== undefined ? force : bar.classList.contains('hidden');
  bar.classList.toggle('hidden', !nextOpen);
};

win.launchCompareModelsScan = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return win.openOnboardingWizard(3);
  const checked = Array.from(document.querySelectorAll<HTMLInputElement>('.compare-profile-chk:checked')).map((c) => c.value);
  if (checked.length < 2) {
    return showToast('warn', 'Check at least 2 AI model profiles to run a parallel comparison.');
  }
  const target = (document.getElementById('launchTarget') as HTMLSelectElement).value;
  const mode = (document.getElementById('launchMode') as HTMLSelectElement).value;
  const auditDepth = (document.getElementById('launchDepth') as HTMLSelectElement | null)?.value || 'standard';
  const prSel = document.getElementById('launchPrSelect') as HTMLSelectElement;
  const selectedOpt = prSel.options[prSel.selectedIndex];
  const prNumber = target === 'pr' && prSel.value ? Number(prSel.value) : undefined;
  const verifierProfileId = (document.getElementById('launcherVerifierSelect') as HTMLSelectElement | null)?.value || undefined;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ jobs?: Array<{ id: string }>; error?: string }>('/api/jobs/compare', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        target: target === 'docs' ? 'local_uncommitted' : target,
        mode,
        auditDepth,
        prNumber,
        baseRef: selectedOpt?.dataset?.base,
        headRef: selectedOpt?.dataset?.head,
        directoryPath: target === 'directory' ? (document.getElementById('launchDirInput') as HTMLInputElement).value.trim() : undefined,
        enableExternalSast: (document.getElementById('toggleSast') as HTMLInputElement | null)?.checked !== false,
        profileIds: checked,
        verifierProfileId
      })
    });
    if (res.error) return showToast('err', res.error);
    if (res.jobs?.length) {
      state.selectedJobId = res.jobs[0]!.id;
      playSoundFx('started');
      showToast('ok', `Queued ${res.jobs.length} parallel comparison scans.`);
      await refreshJobs();
    }
  });
};

win.refreshPreFlightEstimate = async (btnEl?: HTMLElement | null) => {
  const run = async () => {
    const el = document.getElementById('estimateSummary');
    if (!el) return;
    if (!state.selectedRepoId) { el.textContent = t('estimatePending'); return; }
    const target = (document.getElementById('launchTarget') as HTMLSelectElement).value;
    if (target === 'docs') { el.textContent = 'Docs generator uses local AST graph + optional BYOK AI synthesis.'; return; }
    const mode = (document.getElementById('launchMode') as HTMLSelectElement).value;
    const auditDepth = (document.getElementById('launchDepth') as HTMLSelectElement | null)?.value || 'standard';
    const discoveryProfileId = (document.getElementById('launcherAiSelect') as HTMLSelectElement | null)?.value || undefined;
    const verifierProfileId = (document.getElementById('launcherVerifierSelect') as HTMLSelectElement | null)?.value || undefined;
    const res = await api('/api/jobs/estimate', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        target,
        mode,
        auditDepth,
        ...(discoveryProfileId ? { profileId: discoveryProfileId, discoveryProfileId } : {}),
        ...(verifierProfileId ? { verifierProfileId } : {})
      })
    }).catch(() => ({}));
    if (res.estimate) {
      const e = res.estimate;
      const modelLabel =
        e.verifierModel && e.verifierModel !== e.model ? `${e.model} + Verifier: ${e.verifierModel}` : e.model;
      const costBadge =
        mode === 'fast'
          ? '$0.00 (Fast Deterministic SAST Only · 0 AI Tokens)'
          : e.isLocalFree
            ? `$0.00 (Free / Local · ${modelLabel})`
            : `~$${Number(e.estimatedCostUsd ?? 0).toFixed(4)} (${modelLabel})`;
      const depthTag = auditDepth === 'exhaustive_fortress' ? ' · Deep Multi-Pass' : '';
      const fileCountNum = Number(e.fileCount ?? 0);
      const eligibleNum = e.eligibleCodeFiles !== undefined ? Number(e.eligibleCodeFiles) : null;
      const testNum = e.testFilesCount !== undefined ? Number(e.testFilesCount) : 0;
      const nonCodeNum = e.nonCodeFilesCount !== undefined ? Number(e.nonCodeFilesCount) : 0;
      const fileBreakdown =
        eligibleNum !== null
          ? `${fileCountNum.toLocaleString()} files (${eligibleNum.toLocaleString()} code, ${testNum.toLocaleString()} tests, ${nonCodeNum.toLocaleString()} other)`
          : `${fileCountNum.toLocaleString()} files`;
      const sliceCountNum = Number(e.semanticSliceCount ?? e.estimatedSliceCount ?? (fileCountNum > 0 ? 1 : 0));
      const batchCountNum = Number(e.estimatedBatchCount ?? sliceCountNum);
      const durSec = Number(e.estimatedDurationSec ?? 0);
      const etaBadge = durSec >= 60 ? `~${Math.round(durSec / 60)}m ETA` : durSec > 0 ? `~${durSec}s ETA` : '';
      el.textContent = `Est${depthTag}: ${fileBreakdown} · ${sliceCountNum.toLocaleString()} slices (${batchCountNum.toLocaleString()} batches) · ~${Number(e.estimatedTotalTokens ?? e.astSlicedTokens ?? 0).toLocaleString()} tokens (${e.tokenSavingsPercent ?? 0}% AST saved)${etaBadge ? ` · ${etaBadge}` : ''} · ${costBadge}`;
    }
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.refreshOpenPrs = async (btnEl?: HTMLElement | null) => {
  const run = async () => {
    const sel = document.getElementById('launchPrSelect') as HTMLSelectElement | null;
    if (!sel) return;
    const repo = state.repos.find((r) => r.id === state.selectedRepoId);
    if (!repo?.githubOwner || !repo?.githubRepo) {
      sel.innerHTML = '<option value="">Local-only repo (no GitHub remote)</option>';
      syncCustomSelectFace(sel);
      return;
    }
    sel.innerHTML = '<option value="">Loading open PRs...</option>';
    syncCustomSelectFace(sel);
    const res = await api(`/api/github/repos/${encodeURIComponent(repo.githubOwner)}/${encodeURIComponent(repo.githubRepo)}/pulls`);
    if (res.error || !res.pulls?.length) {
      sel.innerHTML = `<option value="">${escapeHtml(res.error || 'No open Pull Requests')}</option>`;
      syncCustomSelectFace(sel);
      return;
    }
    sel.innerHTML = res.pulls.map((p: { number: number; baseRef: string; headRef: string; title: string; author: string }) => `<option value="${p.number}" data-base="${escapeHtml(p.baseRef)}" data-head="${escapeHtml(p.headRef)}">#${p.number} ${escapeHtml(p.title)} (${escapeHtml(p.author)})</option>`).join('');
    syncCustomSelectFace(sel);
    if ((document.getElementById('launchTarget') as HTMLSelectElement | null)?.value === 'pr') {
      void win.loadPrCommitsForLauncher?.();
    }
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.launchConfiguredScan = async (btnEl: HTMLElement | null) => {
  if (!state.selectedRepoId) return win.openOnboardingWizard(3);
  const target = (document.getElementById('launchTarget') as HTMLSelectElement).value;
  if (target === 'docs') return win.generateDocsAction(btnEl);
  await withButtonLoading(btnEl, async () => {
    const mode = (document.getElementById('launchMode') as HTMLSelectElement).value;
    const auditDepth = (document.getElementById('launchDepth') as HTMLSelectElement | null)?.value || 'standard';
    const prSel = document.getElementById('launchPrSelect') as HTMLSelectElement;
    const selectedOpt = prSel.options[prSel.selectedIndex];
    const prNumber = target === 'pr' && prSel.value ? Number(prSel.value) : undefined;
    if (target === 'pr' && !prNumber) { showToast('err', 'Select an open Pull Request first.'); return; }
    const prScope =
      target === 'pr'
        ? (((document.getElementById('launchPrScope') as HTMLSelectElement | null)?.value || 'auto_incremental') as
            | 'auto_incremental'
            | 'full_pr'
            | 'single_commit')
        : undefined;
    const targetCommitSha =
      target === 'pr' && prScope === 'single_commit'
        ? (document.getElementById('launchPrCommitSelect') as HTMLSelectElement | null)?.value || undefined
        : undefined;
    if (target === 'pr' && prScope === 'single_commit' && !targetCommitSha) {
      showToast('err', 'Select a commit from the PR commit dropdown.');
      return;
    }
    state.findingsViewCleared = false;
    const profileId = (document.getElementById('launcherAiSelect') as HTMLSelectElement | null)?.value || undefined;
    const verifierProfileId = (document.getElementById('launcherVerifierSelect') as HTMLSelectElement | null)?.value || undefined;
    const postGhEl = document.getElementById('launchPostGh') as HTMLInputElement | null;
    const res = await api('/api/jobs', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        target,
        mode,
        auditDepth,
        prNumber,
        ...(prScope ? { prScope } : {}),
        ...(targetCommitSha ? { targetCommitSha } : {}),
        baseRef: selectedOpt?.dataset?.base,
        headRef: selectedOpt?.dataset?.head,
        directoryPath: target === 'directory' ? (document.getElementById('launchDirInput') as HTMLInputElement).value.trim() : undefined,
        enableExternalSast: (document.getElementById('toggleSast') as HTMLInputElement | null)?.checked !== false,
        postToGithub: target === 'pr' ? Boolean(postGhEl?.checked) : false,
        saveMarkdownOnce: (document.getElementById('launchSaveMd') as HTMLInputElement).checked,
        ...(profileId ? { profileId, discoveryProfileId: profileId } : {}),
        ...(verifierProfileId ? { verifierProfileId } : {})
      })
    });
    if (res.error) return showToast('err', res.error);
    if (res.job) { state.selectedJobId = res.job.id; playSoundFx('started'); showToast('ok', `Queued ${mode} scan (${target}).`); await refreshJobs(); }
  });
};

const repoForm = document.getElementById('repoModalForm');
if (repoForm) {
  repoForm.onsubmit = async (e) => {
    e.preventDefault();
    const res = await api('/api/repos', {
      method: 'POST',
      body: JSON.stringify({
        localPath: (document.getElementById('modalLocalPath') as HTMLInputElement).value.trim() || undefined,
        githubOwner: (document.getElementById('modalGhOwner') as HTMLInputElement).value.trim() || undefined,
        githubRepo: (document.getElementById('modalGhRepo') as HTMLInputElement).value.trim() || undefined,
        autofixEnabled: (document.getElementById('modalAutofix') as HTMLInputElement).checked
      })
    });
    if (res.error) return showToast('err', res.error);
    if (res.repo) {
      state.selectedRepoId = res.repo.id;
      (document.getElementById('repoModal') as HTMLDialogElement).close();
      showToast('ok', `Connected repository ${res.repo.name}`);
      await refreshAll();
    }
  };
}

const removingRepoIds = new Set<string>();
win.removeRepo = async (repoId: string, btnEl?: HTMLElement | null) => {
  if (removingRepoIds.has(repoId)) return;
  removingRepoIds.add(repoId);
  if (btnEl) (btnEl as HTMLButtonElement).disabled = true;
  try {
    const res = await api<{ ok?: boolean; error?: string }>(`/api/repos/${encodeURIComponent(repoId)}`, { method: 'DELETE' });
    if (res?.error) {
      showToast('err', res.error);
      return;
    }
    if (state.selectedRepoId === repoId) {
      state.selectedRepoId = null;
      state.docsCache = null;
    }
    showToast('info', 'Repository removed.');
    await Promise.all([refreshRepos(), refreshJobs()]);
    updateWorkbenchTabBadges();
  } catch (err) {
    showToast('err', err instanceof Error ? err.message : 'Failed to remove repository.');
  } finally {
    removingRepoIds.delete(repoId);
    if (btnEl) (btnEl as HTMLButtonElement).disabled = false;
  }
};
win.selectRepo = async (id: string) => { state.selectedRepoId = id; state.docsCache = null; updateWorkbenchTabBadges(); await Promise.all([refreshRepos(), win.loadOutputRule(), win.loadMemoryRules()]); };
win.clearCompletedJobs = async (btnEl: HTMLElement | null) => {
  const mustConfirm = (document.getElementById('settingsConfirmClearScans') as HTMLInputElement | null)?.checked !== false;
  if (mustConfirm && !(await safeConfirmDialog('Clear completed scan history from the sidebar?', { title: 'Clear Scan History', confirmText: 'Clear History', danger: true }))) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/jobs/history', { method: 'DELETE' });
    if (res.error) return showToast('err', res.error);
    state.fullJobCache = {};
    showToast('info', `Cleared ${res.cleared || 0} completed job(s).`);
    await refreshJobs();
    updateWorkbenchTabBadges();
  });
};
win.clearSelectedFindingsView = () => { state.findingsViewCleared = true; state.selectedJobId = null; state.selectedFindingIds = []; void renderSelectedJob(); };

// --- 1-Click Public Git URL & PR URL Scanner + Responsible Contributor Workflow ---
let gitUrlEstimateTimer: ReturnType<typeof setTimeout> | null = null;
let lastPrFeedbackInlineComments: Array<{ path: string; line: number; body: string }> = [];

win.toggleFindingSelected = (findingId: string, checked: boolean) => {
  const next = new Set(state.selectedFindingIds);
  if (checked) next.add(findingId);
  else next.delete(findingId);
  state.selectedFindingIds = Array.from(next);
  syncBulkSelectionBar();
};

win.selectAllVisibleFindings = () => {
  state.selectedFindingIds = [...state.visibleFindingIds];
  syncBulkSelectionBar();
  void renderSelectedJob();
};

win.clearFindingSelection = () => {
  state.selectedFindingIds = [];
  syncBulkSelectionBar();
  void renderSelectedJob();
};

win.bulkRevalidateSelected = async (btnEl?: HTMLElement | null) => {
  if (state.selectedFindingIds.length === 0) return;
  await win.revalidateAction?.(state.selectedFindingIds, btnEl || null);
};

win.setQuickFilterChip = setQuickFilterChip;

win.copyFindingFixPrompt = async (findingId: string, btnEl?: HTMLElement | null) => {
  const job = state.fullJobCache[state.selectedJobId || ''] || state.jobs.find((j) => j.id === state.selectedJobId);
  const f = job?.resultJson?.findings?.find((x) => x.id === findingId);
  if (!f) return showToast('warn', 'Finding details not loaded yet.');
  const callers = f.blast_radius?.direct_callers?.slice(0, 6).join(', ') || 'none detected';
  const trace = f.call_path?.length ? `\nCall/Taint Path: ${f.call_path.join(' -> ')}` : '';
  const prompt = [
    `Fix this verified ${f.severity.toUpperCase()} issue in \`${f.file}:${f.line_start}-${f.line_end}\`:`,
    `- Rule: ${f.rule_id || f.source} (${f.category})`,
    `- Issue: ${f.title}`,
    `- Details: ${f.body}`,
    `- Direct Callers (Blast Radius ${f.blast_radius?.risk_score ?? 0}/100): ${callers}${trace}`,
    `- Required Fix: ${f.recommendation}`,
    f.patch_suggestion ? `\nSuggested Patch Reference:\n\`\`\`\n${f.patch_suggestion}\n\`\`\`` : ''
  ].filter(Boolean).join('\n');
  await navigator.clipboard.writeText(prompt);
  if (btnEl) {
    const old = btnEl.textContent;
    btnEl.textContent = 'Copied ✓';
    setTimeout(() => { btnEl.textContent = old || 'Copy Fix Prompt'; }, 1400);
  }
  showToast('ok', 'Copied AI Fix Prompt to clipboard!');
};

win.applyScanPreset = (preset: string, btnEl?: HTMLElement | null) => {
  document.querySelectorAll('#scanPresetsBar .scan-preset-pill').forEach((el) => el.classList.remove('active'));
  btnEl?.classList.add('active');
  const modeSel = document.getElementById('launchMode') as HTMLSelectElement | null;
  const depthSel = document.getElementById('launchDepth') as HTMLSelectElement | null;
  if (modeSel) {
    modeSel.value =
      preset === 'seo_geo_aeo' ? 'seo-geo'
        : preset === 'supply_chain' ? 'security'
          : preset === 'testing_perf' ? 'test-suite'
            : 'comprehensive';
  }
  if (depthSel) {
    depthSel.value = preset === 'security_code' ? 'exhaustive_fortress' : 'standard';
  }
  void win.refreshPreFlightEstimate?.();
};

win.openGitUrlModal = (prefillUrl = '') => {
  const inp = document.getElementById('gitUrlInput') as HTMLInputElement | null;
  if (inp && prefillUrl) inp.value = prefillUrl;
  win.previewGitUrlInput();
  safeShowModal('gitUrlModal', { focusSelector: '#gitUrlInput' });
  if (inp) inp.focus();
};

win.previewGitUrlInput = () => {
  const inp = document.getElementById('gitUrlInput') as HTMLInputElement | null;
  const preview = document.getElementById('gitUrlParsedPreview');
  const modeSel = document.getElementById('gitUrlModeSelect') as HTMLSelectElement | null;
  if (!inp || !preview) return;
  const raw = inp.value.trim();
  if (!raw) {
    preview.textContent = 'Paste a URL to inspect provider, repository slug, or PR target.';
    return;
  }
  const isPrUrl = /\/pull\/\d+|\/-\/merge_requests\/\d+|\/pull-requests\/\d+|\/pullrequest\/\d+|\/pulls\/\d+/i.test(raw);
  const prMatch = raw.match(/\/(?:pull|-\/merge_requests|pull-requests|pullrequest|pulls)\/(\d+)/i);
  if (isPrUrl && modeSel && (modeSel.value === 'comprehensive' || modeSel.value === 'deep')) {
    modeSel.value = 'debate';
  }
  let parsedHost = '';
  try {
    parsedHost = new URL(raw).hostname.toLowerCase();
  } catch {
    parsedHost = '';
  }
  const provider =
    parsedHost === 'gitlab.com' || parsedHost.startsWith('gitlab.') || parsedHost.endsWith('.gitlab.com')
      ? 'GitLab'
      : parsedHost === 'bitbucket.org' || parsedHost.endsWith('.bitbucket.org')
        ? 'Bitbucket'
        : parsedHost === 'dev.azure.com' || parsedHost.endsWith('.visualstudio.com')
          ? 'Azure DevOps'
          : parsedHost === 'codeberg.org' || parsedHost.startsWith('gitea.') || parsedHost.startsWith('forgejo.')
            ? 'Gitea / Forgejo'
            : 'GitHub';
  preview.innerHTML = isPrUrl
    ? `Detected <strong>${provider} Pull/Merge Request #${escapeHtml(prMatch?.[1] || '')}</strong> · Will shallow-clone public refs and review diff.`
    : `Detected <strong>${provider} Public Repository</strong> (${escapeHtml(raw)}) · Anonymous shallow clone ready.`;
  if (gitUrlEstimateTimer) clearTimeout(gitUrlEstimateTimer);
  gitUrlEstimateTimer = setTimeout(() => { void win.refreshGitUrlEstimate(); }, 220);
};

win.refreshGitUrlEstimate = async () => {
  const raw = (document.getElementById('gitUrlInput') as HTMLInputElement | null)?.value.trim() || '';
  const mode = (document.getElementById('gitUrlModeSelect') as HTMLSelectElement | null)?.value || 'comprehensive';
  const estBox = document.getElementById('gitUrlEstimateText');
  if (!estBox) return;
  if (!raw) {
    estBox.textContent = 'Pre-Flight token & cost estimate will appear here once a valid URL is entered.';
    return;
  }
  const res = await api('/api/jobs/estimate', {
    method: 'POST',
    body: JSON.stringify({ url: raw, mode })
  }).catch(() => ({ error: 'Unable to estimate URL' }));
  if (res.error) {
    estBox.textContent = `URL check: ${res.error}`;
    return;
  }
  const b = res.budget || {};
  estBox.textContent = b.isLocalFree
    ? `Mode: ${mode} · Zero-Cost Local Deterministic Engine ($0.0000 · ~${b.estimatedInputTokens ?? 0} context tokens)`
    : `Estimated ~${b.estimatedInputTokens ?? 0} tokens (~$${Number(b.estimatedCostUsd ?? 0).toFixed(4)}) via ${b.provider || 'BYOK'}`;
};

win.confirmGitUrlImportAndScan = async (ev?: Event) => {
  if (ev) ev.preventDefault();
  const btn = document.getElementById('gitUrlSubmitBtn');
  const rawUrl = (document.getElementById('gitUrlInput') as HTMLInputElement | null)?.value.trim() || '';
  const mode = (document.getElementById('gitUrlModeSelect') as HTMLSelectElement | null)?.value || 'comprehensive';
  if (!rawUrl) return showToast('err', 'Paste a repository or PR URL first.');

  await withButtonLoading(btn, async () => {
    const imported = await api('/api/repos/import-url', {
      method: 'POST',
      body: JSON.stringify({ url: rawUrl })
    });
    if (imported.error) return showToast('err', imported.error);

    const repo = imported.repo;
    const parsed = imported.parsed || {};
    const prMeta = imported.prMetadata;
    state.selectedRepoId = repo.id;
    state.findingsViewCleared = false;

    const target =
      parsed.kind === 'pr' && parsed.prNumber
        ? 'pr'
        : mode === 'deep'
          ? 'main_full'
          : 'directory';

    const jobRes = await api('/api/jobs', {
      method: 'POST',
      body: JSON.stringify({
        repoId: repo.id,
        target,
        mode,
        prNumber: parsed.prNumber,
        baseRef: prMeta?.baseRef ?? repo.defaultBranch,
        headRef: prMeta?.headRef
      })
    });
    (document.getElementById('gitUrlModal') as HTMLDialogElement | null)?.close();
    if (jobRes.error) return showToast('err', jobRes.error);
    if (jobRes.job) {
      state.selectedJobId = jobRes.job.id;
      showToast('ok', `Cloned ${repo.name} & started ${mode} scan!`);
      await refreshAll();
    }
  });
};

win.importUrlFromWizard = async (btnEl?: HTMLElement | null) => {
  const raw = (document.getElementById('wizGitUrlInput') as HTMLInputElement | null)?.value.trim() || '';
  if (!raw) return showToast('err', 'Enter a public Git URL first.');
  await withButtonLoading(btnEl, async () => {
    const imported = await api('/api/repos/import-url', {
      method: 'POST',
      body: JSON.stringify({ url: raw })
    });
    if (imported.error) return showToast('err', imported.error);
    state.selectedRepoId = imported.repo.id;
    state.onboardingState.steps.target = 'done';
    void persistOnboardingState();
    showToast('ok', `Connected ${imported.repo.name}. Complete Privacy & Tour or launch a scan!`);
    win.showWizardStep(4);
    await refreshRepos();
  });
};

win.openPrFeedbackModal = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a repository first.');
  const job = state.jobs.find((j) => j.id === state.selectedJobId);
  await withButtonLoading(btnEl, async () => {
    const draft = await api('/api/github/draft-pr-feedback', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        jobId: state.selectedJobId || undefined,
        prNumber: job?.prNumber || undefined,
        findingIds: state.selectedFindingIds
      })
    });
    if (draft.error) return showToast('err', draft.error);
    lastPrFeedbackInlineComments = draft.inlineComments || [];
    const prNumEl = document.getElementById('prFeedbackPrNumber') as HTMLInputElement | null;
    const mdEl = document.getElementById('prFeedbackMarkdown') as HTMLTextAreaElement | null;
    const countEl = document.getElementById('prFeedbackInlineCount');
    if (prNumEl) prNumEl.value = job?.prNumber ? String(job.prNumber) : '';
    if (mdEl) mdEl.value = draft.markdown || '';
    if (countEl) countEl.textContent = `${lastPrFeedbackInlineComments.length} inline diff comment(s) prepared · ${draft.selectedCount ?? 0} selected finding(s)`;
    safeShowModal('prFeedbackModal');
  });
};

win.copyPrFeedbackDraft = async () => {
  const md = (document.getElementById('prFeedbackMarkdown') as HTMLTextAreaElement | null)?.value || '';
  if (!md.trim()) return showToast('err', 'Review draft is empty.');
  await navigator.clipboard.writeText(md);
  showToast('ok', 'Copied Markdown PR review to clipboard!');
};

win.submitPrFeedbackToGithub = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return;
  const prNumber = Number((document.getElementById('prFeedbackPrNumber') as HTMLInputElement | null)?.value || 0);
  const summaryMarkdown = (document.getElementById('prFeedbackMarkdown') as HTMLTextAreaElement | null)?.value || '';
  if (!prNumber || prNumber < 1) return showToast('err', 'Enter a valid Pull Request number (#).');
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/github/submit-pr-feedback', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        prNumber,
        summaryMarkdown,
        inlineComments: lastPrFeedbackInlineComments,
        humanConfirmed: true
      })
    });
    if (res.error) return showToast('err', res.error);
    (document.getElementById('prFeedbackModal') as HTMLDialogElement | null)?.close();
    showToast('ok', `Posted human-reviewed comment review (#${res.reviewId})!`);
  });
};

win.openContributePrModal = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a repository first.');
  await withButtonLoading(btnEl, async () => {
    const info = await api(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/working-changes`);
    if (info.error) return showToast('err', info.error);
    const changes: Array<{ file: string; status: string; patchStatus: string; checksPassed: boolean }> = info.changes || [];
    const owner = info.upstreamOwner || 'owner';
    const repoName = info.upstreamRepo || 'repo';

    const discEl = document.getElementById('contributePrDisclosure');
    if (discEl) {
      discEl.innerHTML = `<strong>Fork &amp; Feature Branch Disclosure:</strong> This will fork <code>${escapeHtml(owner)}/${escapeHtml(repoName)}</code> to your GitHub account, push branch <code>codepulse/fix-...</code>, and open a Pull Request against <code>${escapeHtml(info.defaultBranch || 'main')}</code>.`;
    }

    const listEl = document.getElementById('contributePrFilesList');
    if (listEl) {
      listEl.innerHTML =
        changes.length === 0
          ? '<div class="muted">No modified/verified files detected yet. Run Worktree Auto-Fix or edit via Monaco Diff first.</div>'
          : changes
              .map(
                (c) => `
          <label class="list-item row-gap" style="align-items:center">
            <input type="checkbox" class="contrib-file-cb" value="${escapeHtml(c.file)}" ${c.patchStatus === 'verified_fixed' || c.checksPassed ? 'checked' : ''} />
            <span class="mono" style="flex:1">${escapeHtml(c.file)}</span>
            <span class="pill ${c.patchStatus === 'verified_fixed' || c.checksPassed ? 'pill-ok' : 'pill-warn'}">${c.patchStatus === 'verified_fixed' ? 'Revalidated ✓' : escapeHtml(c.patchStatus)}</span>
          </label>`
              )
              .join('');
    }

    const branchEl = document.getElementById('contributePrBranch') as HTMLInputElement | null;
    if (branchEl && !branchEl.value) branchEl.value = `codepulse/fix-${Date.now().toString(36)}`;
    const titleEl = document.getElementById('contributePrTitle') as HTMLInputElement | null;
    if (titleEl && !titleEl.value) {
      titleEl.value = changes.length > 0 ? `fix: resolve verified issue in ${changes[0]!.file}` : 'fix: verified security & reliability fix';
    }
    const bodyEl = document.getElementById('contributePrBody') as HTMLTextAreaElement | null;
    if (bodyEl && !bodyEl.value) {
      bodyEl.value = [
        '### Summary',
        'Addresses a verified issue identified during local static/AST analysis.',
        '',
        '### Verification',
        changes.some((c) => c.patchStatus === 'verified_fixed' || c.checksPassed)
          ? '- Before: Static/SAST rule flagged vulnerability -> After: Revalidated clean + local checks green.'
          : '- Manually inspected and verified diff locally before submission.'
      ].join('\n');
    }

    safeShowModal('contributePrModal');
  });
};

win.confirmContributePr = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return;
  const selectedFiles = Array.from(document.querySelectorAll('.contrib-file-cb:checked'))
    .map((el) => (el as HTMLInputElement).value)
    .filter(Boolean);
  const branchName = (document.getElementById('contributePrBranch') as HTMLInputElement | null)?.value.trim() || '';
  const prTitle = (document.getElementById('contributePrTitle') as HTMLInputElement | null)?.value.trim() || '';
  const prBody = (document.getElementById('contributePrBody') as HTMLTextAreaElement | null)?.value.trim() || '';
  if (selectedFiles.length === 0) return showToast('err', 'Select at least one verified modified file first.');
  if (!prTitle) return showToast('err', 'Enter a descriptive Pull Request title.');

  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/github/contribute-pr', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        selectedFiles,
        branchName,
        prTitle,
        prBody,
        humanConfirmed: true
      })
    });
    if (res.error) return showToast('err', res.error);
    (document.getElementById('contributePrModal') as HTMLDialogElement | null)?.close();
    showToast('ok', `Opened PR #${res.prNumber}: ${res.prUrl}`, 8000);
  });
};
win.selectJob = async (id: string) => {
  state.findingsViewCleared = false;
  state.selectedJobId = id;
  const matchedJob = state.jobs.find((j) => j.id === id);
  if (matchedJob?.repoId && matchedJob.repoId !== state.selectedRepoId && state.repos.some((r) => r.id === matchedJob.repoId)) {
    state.selectedRepoId = matchedJob.repoId;
  }
  await refreshJobs();
};

win.showJobDetailsModal = (jobId: string) => {
  const j = state.jobs.find((x) => x.id === jobId);
  if (!j) return;
  const modal = document.getElementById('savedReportModal') as HTMLDialogElement | null;
  const title = document.getElementById('savedReportTitle');
  const meta = document.getElementById('savedReportMeta');
  const body = document.getElementById('savedReportBody');
  if (modal && title && meta && body) {
    title.textContent = `Job Details · ${j.repoName || 'Repository'} (${j.mode})`;
    meta.textContent = `Status: ${j.status.toUpperCase()} · Progress: ${j.progress}% · Target: ${j.target}`;
    body.innerHTML = `<pre class="code-block" style="white-space:pre-wrap">${escapeHtml(j.currentStep || j.summary || 'No extra status message recorded.')}</pre>`;
    safeShowModal(modal);
  }
};

win.toggleSidebarAccordion = (sectionId: string) => {
  const sec = document.getElementById(sectionId);
  if (!sec) return;
  const collapsed = sec.classList.toggle('collapsed');
  const btn = sec.querySelector<HTMLButtonElement>('.sidebar-collapse-btn');
  const caret = sec.querySelector('.acc-caret');
  if (btn) btn.setAttribute('aria-expanded', String(!collapsed));
  if (caret) caret.textContent = collapsed ? '▸' : '▾';
  try {
    localStorage.setItem(`codepulse_sidebar_acc_${sectionId}`, collapsed ? '1' : '0');
  } catch {
    // ignore storage errors
  }
  void api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ sidebarAccordions: { [sectionId]: collapsed } })
  }).catch(() => undefined);
};

win.toggleRepoListExpand = () => {
  const repoList = document.getElementById('repoList');
  const btn = document.getElementById('repoListExpandBtn');
  if (!repoList) return;
  const expanded = repoList.classList.toggle('repo-list-expanded');
  if (btn) btn.textContent = expanded ? 'Fit' : 'Expand';
};

function restoreSidebarAccordionFromLocalCache(): void {
  for (const sectionId of ['sidebarReposSection', 'sidebarWorkbenchSection']) {
    const val = localStorage.getItem(`codepulse_sidebar_acc_${sectionId}`);
    if (val !== '1' && val !== '0') continue;
    const collapsed = val === '1';
    const sec = document.getElementById(sectionId);
    if (!sec) continue;
    sec.classList.toggle('collapsed', collapsed);
    const btn = sec.querySelector<HTMLButtonElement>('.sidebar-collapse-btn');
    const caret = sec.querySelector('.acc-caret');
    if (btn) btn.setAttribute('aria-expanded', String(!collapsed));
    if (caret) caret.textContent = collapsed ? '▸' : '▾';
  }
}
win.cancelJob = async (jobId: string, btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST', body: '{}' });
    if (!res || res.error) {
      showToast('err', res?.error || `Failed to cancel job ${jobId.slice(0, 8)}.`);
      await refreshJobs();
      return;
    }
    showToast('info', `Cancelled job ${jobId.slice(0, 8)}.`);
    await refreshJobs();
  });
};
win.retryJob = async (jobId: string, btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    state.findingsViewCleared = false;
    const res = await api(`/api/jobs/${encodeURIComponent(jobId)}/retry`, { method: 'POST', body: '{}' });
    if (!res || res.error) {
      showToast('err', res?.error || 'Failed to retry scan job.');
      await refreshJobs();
      return;
    }
    if (res.job) state.selectedJobId = res.job.id;
    showToast('ok', 'Re-queued scan job.');
    await refreshJobs();
  });
};

let activeBatchPrModalCtx: { prNumber: number; repoId: string; batchId: string } | null = null;

win.openBatchPrAutofixModal = async (jobId: string, prNumber: number, btnEl?: HTMLElement | null) => {
  const job = state.jobs.find((j) => j.id === jobId) || state.fullJobCache[jobId];
  const repoId = job?.repoId || state.selectedRepoId;
  if (!repoId || !prNumber) {
    showToast('err', 'Select a Pull Request scan job first.');
    return;
  }
  const modal = document.getElementById('batchPrAutofixModal') as HTMLDialogElement | null;
  const statsEl = document.getElementById('batchPrFixStats');
  const diffPre = document.getElementById('batchPrFixDiffPre');
  const msgInput = document.getElementById('batchPrCommitMsgInput') as HTMLInputElement | null;
  const confirmBtn = document.getElementById('confirmBatchPrCommitBtn') as HTMLButtonElement | null;
  activeBatchPrModalCtx = null;
  if (statsEl) statsEl.textContent = `Synthesizing & validating AST fixes for PR #${prNumber} inside isolated worktree...`;
  if (diffPre) diffPre.textContent = 'Running worktree auto-fix & validation checks...';
  if (confirmBtn) confirmBtn.disabled = true;
  safeShowModal(modal);

  await withButtonLoading(btnEl ?? null, async () => {
    const res = await api<{
      ok?: boolean;
      batchId?: string;
      totalFixed?: number;
      skippedFindings?: Array<{ findingId: string; reason: string }>;
      unifiedDiff?: string;
      checksPassed?: boolean;
      defaultCommitMessage?: string;
      error?: string;
    }>(`/api/prs/${prNumber}/autofix-batch`, {
      method: 'POST',
      body: JSON.stringify({
        repoId,
        jobId,
        ...(state.selectedFindingIds.length > 0 ? { findingIds: state.selectedFindingIds, mode: 'selected' } : { mode: 'blockers' }),
        optIn: true
      })
    }).catch((err: Error): {
      ok?: boolean;
      batchId?: string;
      totalFixed?: number;
      skippedFindings?: Array<{ findingId: string; reason: string }>;
      unifiedDiff?: string;
      checksPassed?: boolean;
      defaultCommitMessage?: string;
      error?: string;
    } => ({ ok: false, error: err.message }));

    if (!res.ok || !res.batchId) {
      if (statsEl) statsEl.textContent = res.error || 'Batch PR Auto-Fix could not generate verified patches.';
      if (diffPre) diffPre.textContent = res.error || 'No patchable diff generated.';
      showToast('err', res.error || 'Batch PR Auto-Fix failed.');
      return;
    }

    activeBatchPrModalCtx = { prNumber, repoId, batchId: res.batchId };
    const skippedCount = res.skippedFindings?.length ?? 0;
    if (statsEl) {
      statsEl.textContent = `Ready: ${res.totalFixed ?? 0} verified fix(es) · ${skippedCount} skipped · Worktree Checks: ${res.checksPassed ? 'PASSED' : 'CHECKED'}`;
    }
    if (diffPre) {
      diffPre.textContent = res.unifiedDiff || '(No diff changes produced)';
    }
    if (msgInput) {
      msgInput.value = res.defaultCommitMessage || `fix(codepulse): resolve ${res.totalFixed ?? 1} verified blocker(s) in PR #${prNumber}`;
    }
    if (confirmBtn) {
      confirmBtn.disabled = (res.totalFixed ?? 0) === 0;
    }
  });
};

win.confirmBatchPrCommitAndRescan = async (btnEl?: HTMLElement | null) => {
  if (!activeBatchPrModalCtx) return;
  const { prNumber, repoId, batchId } = activeBatchPrModalCtx;
  const commitMessage = (document.getElementById('batchPrCommitMsgInput') as HTMLInputElement | null)?.value.trim() || undefined;
  const autoRescan = Boolean((document.getElementById('batchPrAutoRescanChk') as HTMLInputElement | null)?.checked);
  await withButtonLoading(btnEl ?? null, async () => {
    const res = await api<{
      ok?: boolean;
      shortSha?: string;
      commitSha?: string;
      pushed?: boolean;
      rescanJobId?: string | null;
      error?: string;
    }>(`/api/prs/${prNumber}/commit-and-rescan`, {
      method: 'POST',
      body: JSON.stringify({
        repoId,
        batchId,
        commitMessage,
        humanConfirmed: true,
        autoRescan
      })
    }).catch((err: Error): {
      ok?: boolean;
      shortSha?: string;
      commitSha?: string;
      pushed?: boolean;
      rescanJobId?: string | null;
      error?: string;
    } => ({ ok: false, error: err.message }));

    if (!res.ok) {
      showToast('err', res.error || 'Failed to commit & push batch PR fix.');
      return;
    }
    (document.getElementById('batchPrAutofixModal') as HTMLDialogElement | null)?.close();
    activeBatchPrModalCtx = null;
    if (res.rescanJobId) {
      state.selectedJobId = res.rescanJobId;
    }
    playSoundFx('autofix_ready');
    showToast(
      'ok',
      `Committed ${res.shortSha || res.commitSha?.slice(0, 7) || ''}${res.pushed ? ' & pushed to PR' : ''}${res.rescanJobId ? ' — Incremental Verification Scan running!' : ''}`
    );
    await refreshJobs();
  });
};

win.toggleFindingContext = async (findingId: string, btnEl: HTMLElement | null) => {
  const slot = document.getElementById(`ctx-${findingId}`);
  if (!slot) return;
  if (slot.innerHTML.trim()) { slot.innerHTML = ''; return; }
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/findings/${findingId}/context`);
    if (!res.lines?.length) { slot.innerHTML = '<div class="muted" style="margin-top:6px">Source file unavailable locally.</div>'; return; }
    slot.innerHTML = `<div class="diff-panel">${res.lines.map((l: { line: number; text: string }) => `<div class="diff-row ${l.line >= res.highlightStart && l.line <= res.highlightEnd ? 'diff-line-hl' : ''}"><span class="diff-ln">${l.line}</span><span>${escapeHtml(l.text)}</span></div>`).join('')}</div>`;
  });
};

win.dismissFindingToMemory = async (findingId: string, btnEl: HTMLElement | null) => {
  const reason = await safePromptDialog('Reason to teach CodePulse Team Memory (optional):', 'Intentional / mitigated upstream', {
    title: 'Teach Team Memory',
    confirmText: 'Save Rule'
  });
  if (reason === null) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/findings/${findingId}/ignore`, { method: 'POST', body: JSON.stringify({ reason }) });
    if (res.error) return showToast('err', res.error);
    if (state.selectedJobId) delete state.fullJobCache[state.selectedJobId];
    showToast('ok', 'Pattern saved to .codepulse/memory.json.');
    await Promise.all([refreshJobs(), win.loadMemoryRules()]);
  });
};

win.runAction = async (target: string, defaultMode: string, btnEl?: HTMLElement | null, auditDepth?: 'standard' | 'exhaustive_fortress') => {
  if (!state.selectedRepoId) return win.openOnboardingWizard(3);
  await withButtonLoading(btnEl, async () => {
    let mode = defaultMode;
    if (defaultMode !== 'seo-geo' && defaultMode !== 'comprehensive' && defaultMode !== 'test-suite') {
      if ((document.getElementById('toggleAdversarial') as HTMLInputElement).checked) mode = 'adversarial';
      else if ((document.getElementById('toggleDebate') as HTMLInputElement).checked && defaultMode === 'debate') mode = 'debate';
    }
    state.findingsViewCleared = false;
    const res = await api('/api/jobs', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        target,
        mode,
        enableExternalSast: (document.getElementById('toggleSast') as HTMLInputElement | null)?.checked !== false,
        ...(auditDepth ? { auditDepth } : {}),
        saveMarkdownOnce: (document.getElementById('toggleSaveOnce') as HTMLInputElement).checked
      })
    });
    if (res.error) return showToast('err', res.error);
    if (res.job) { state.selectedJobId = res.job.id; playSoundFx('started'); showToast('ok', `Started ${mode} scan.`); await refreshJobs(); }
  });
};

win.copyText = async (txt: string, toastMsg = 'Copied to clipboard.') => { await navigator.clipboard.writeText(txt); showToast('ok', toastMsg, 2600); };
win.copyReportMd = async (jobId: string, btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const { markdown } = await api(`/api/jobs/${jobId}/markdown`); await navigator.clipboard.writeText(markdown); showToast('ok', 'Markdown report copied.'); }); };
win.copyAgentPrompt = async (jobId: string, btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const { markdown } = await api(`/api/jobs/${jobId}/markdown`); await navigator.clipboard.writeText(`Fix all Critical/High CodePulse blockers below and call revalidate_findings:\n\n${markdown}`); showToast('ok', 'AI Agent prompt copied.'); }); };
win.exportJobMd = async (jobId: string, btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const exportDir = (document.getElementById('ruleExportDir') as HTMLInputElement).value || './reports'; const res = await api(`/api/jobs/${jobId}/export-md`, { method: 'POST', body: JSON.stringify({ exportDir }) }); showToast(res.writtenPath ? 'ok' : 'err', res.writtenPath ? `Saved to ${res.writtenPath}` : (res.error || 'Export failed')); }); };
win.exportJobPdf = async (jobId: string, btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const res = await api(`/api/jobs/${jobId}/export-pdf`, { method: 'POST', body: '{}' }); if (res.saved && res.path) return showToast('ok', `Executive PDF saved to ${res.path}`); if (res.printUrl) { window.open(res.printUrl, '_blank'); showToast('info', 'Opened Executive Audit report (Print -> Save as PDF).'); } }); };

win.generateTestsForFinding = async (targetFile: string, findingId: string, btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return;
  const slot = document.getElementById(`testgen-${findingId}`);
  if (slot && slot.childElementCount > 0) { slot.replaceChildren(); return; }
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/testing/generate', { method: 'POST', body: JSON.stringify({ repoId: state.selectedRepoId, targetFile, findingId, writeToDisk: false }) });
    if (res.error) return showToast('err', res.error);
    if (slot) {
      slot.replaceChildren();
      const box = document.createElement('div');
      box.className = 'card form-stack';
      box.style.marginTop = '8px';
      const hdr = document.createElement('div');
      hdr.className = 'card-header';
      const title = document.createElement('strong');
      title.textContent = `${res.framework} -> ${res.suggestedTestPath}`;
      const writeBtn = document.createElement('button');
      writeBtn.type = 'button';
      writeBtn.className = 'btn btn-sm btn-primary';
      writeBtn.textContent = 'Write Test File';
      writeBtn.addEventListener('click', async () => {
        const wRes = await api('/api/testing/generate', { method: 'POST', body: JSON.stringify({ repoId: state.selectedRepoId, targetFile, findingId, writeToDisk: true }) });
        showToast(wRes.writtenPath ? 'ok' : 'err', wRes.writtenPath ? `Saved test: ${wRes.writtenPath}` : 'Write failed');
      });
      hdr.appendChild(title);
      hdr.appendChild(writeBtn);
      const pre = document.createElement('pre');
      pre.className = 'code-block';
      pre.textContent = res.testCode || '';
      box.appendChild(hdr);
      box.appendChild(pre);
      slot.appendChild(box);
    }
  });
};

win.exportContextPack = async (format = 'markdown', btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return win.openOnboardingWizard(3);
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/context-pack/${state.selectedRepoId}?format=${encodeURIComponent(format)}`);
    if (res.error) return showToast('err', res.error);
    await navigator.clipboard.writeText(res.pack.content);
    showToast('ok', `Copied ${format.toUpperCase()} Smart Context Pack (${res.pack.fileCount} files).`);
  });
};

win.autofixFinding = async (findingId: string, btnEl?: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const optIn = (document.getElementById('toggleAutofix') as HTMLInputElement).checked;
    const res = await api(`/api/findings/${findingId}/autofix`, { method: 'POST', body: JSON.stringify({ optIn }) });
    if (res.attempt?.checksOutput) {
      logToRunnerTerminal(`Auto-Fix (${res.attempt.branchName})`, res.attempt.checksOutput, !res.attempt.checksPassed);
    }
    if (res.attempt) {
      notifyWorkspaceEvent({
        event: 'autofix_ready',
        title: 'CodePulse: Auto-Fix Ready',
        body: `Worktree patch ready on ${res.attempt.branchName}.`
      });
    }
    showToast(
      res.attempt ? 'ok' : 'err',
      res.attempt
        ? `Worktree patch ready on ${res.attempt.branchName} (${res.attempt.status}).`
        : (res.error || 'Auto-Fix failed'),
      6500,
      res.snapshotId && state.selectedRepoId
        ? {
            label: 'Undo Fix',
            onClick: async () => {
              const undo = await api('/api/autofix/undo', {
                method: 'POST',
                body: JSON.stringify({ repoId: state.selectedRepoId, snapshotId: res.snapshotId })
              });
              showToast('info', `Restored file ${undo.restoredFile || ''}.`);
            }
          }
        : undefined
    );
  });
};

win.runLiveAccessibilityAuditUi = async (btnEl?: HTMLElement | null) => {
  const inp = document.getElementById('liveAuditUrlInput') as HTMLInputElement | null;
  const url = inp?.value.trim() || window.location.origin;
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/seo-geo/live', { method: 'POST', body: JSON.stringify({ url }) });
    if (res.error) return showToast('err', res.error);
    const lines = (res.findings || []).map((f: { severity: string; rule_id?: string; title: string }) => `[${f.severity.toUpperCase()}] ${f.rule_id || ''}: ${f.title}`);
    logToRunnerTerminal(
      `Live Browser Audit (${res.url}) · A11y: ${res.a11yScore}/100 · SEO: ${res.liveSeoScore}/100`,
      lines.join('\n') || '0 WCAG/SEO runtime violations detected.',
      (res.findings || []).length > 0
    );
    showToast('ok', `Live Audit complete: A11y ${res.a11yScore}/100, SEO ${res.liveSeoScore}/100.`);
  });
};

win.revalidateAction = async (findingIds: string[] | undefined, btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/revalidate', { method: 'POST', body: JSON.stringify({ repoId: state.selectedRepoId, baseScanId: state.selectedJobId, findingIds }) });
    if (state.selectedJobId) delete state.fullJobCache[state.selectedJobId];
    showToast('ok', `Revalidated: ${res.verifiedFixedIds?.length || 0} fixed, ${res.stillOpenIds?.length || 0} still open.`);
    await refreshJobs();
  });
};

const DOC_SECTION_NAMES: Record<string, string> = {
  architectureMd: 'ARCHITECTURE.md',
  sequenceDiagramMd: 'SEQUENCE_FLOW.md',
  apiCatalogMd: 'API_CATALOG.md',
  databaseErdMd: 'DATABASE_ERD.md',
  rbacMatrixMd: 'RBAC_MATRIX.md'
};

function syncDocSectionButtons(activeSec: string): void {
  document.querySelectorAll<HTMLElement>('.doc-sec-btn').forEach((btn) => {
    const isSel = btn.dataset.docsec === activeSec;
    btn.classList.toggle('btn-primary', isSel);
    btn.classList.toggle('btn-ghost', !isSel);
  });
}

win.selectDocSection = async (sec: string) => {
  state.activeDocSection = sec || 'architectureMd';
  syncDocSectionButtons(state.activeDocSection);
  const outEl = document.getElementById('docsOutput');
  if (!state.selectedRepoId) {
    if (outEl) outEl.innerHTML = '<div class="card muted">Select or connect a local repository first to inspect Project Docs.</div>';
    return;
  }
  const activeRepo = state.repos.find((r) => r.id === state.selectedRepoId);
  if (!state.docsCache) {
    if (outEl) outEl.innerHTML = '<div class="card muted">Loading cached documentation from <code>.codepulse/docs</code>...</div>';
    const cachedRes = await api(`/api/docs/${state.selectedRepoId}`).catch(() => ({ docs: null }));
    if (cachedRes.docs) {
      state.docsCache = cachedRes.docs;
    } else if (activeRepo && !activeRepo.localPath) {
      if (outEl) {
        outEl.innerHTML = '<div class="card muted">Clone or connect a local folder first to generate Tree-sitter Project Docs for this remote repository.</div>';
      }
      updateWorkbenchTabBadges();
      return;
    } else {
      if (outEl) outEl.innerHTML = '<div class="card muted">Generating Tree-sitter architecture docs on demand...</div>';
      const generated = await api('/api/docs/generate', { method: 'POST', body: JSON.stringify({ repoId: state.selectedRepoId }) }).catch((err) => ({ error: String(err) }));
      if (generated && !generated.error) state.docsCache = generated;
    }
  }
  const md = state.docsCache?.[state.activeDocSection] || state.docsCache?.architectureMd || '';
  const searchQuery = (document.getElementById('docsSearchInput') as HTMLInputElement | null)?.value.trim() || '';
  updateWorkbenchTabBadges();
  await renderMarkdownWithMermaid(md, searchQuery);
};

win.generateDocsAction = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return win.openOnboardingWizard(3);
  const activeRepo = state.repos.find((r) => r.id === state.selectedRepoId);
  if (activeRepo && !activeRepo.localPath) {
    win.switchTab('docs');
    const outEl = document.getElementById('docsOutput');
    if (outEl) {
      outEl.innerHTML = '<div class="card muted">Clone or connect a local folder first to generate Tree-sitter Project Docs for this remote repository.</div>';
    }
    return showToast('info', 'Clone or connect a local folder first to generate Project Docs.');
  }
  win.switchTab('docs');
  await withButtonLoading(btnEl, async () => {
    const docs = await api('/api/docs/generate', { method: 'POST', body: JSON.stringify({ repoId: state.selectedRepoId }) });
    if (docs.error) return showToast('err', docs.error);
    state.docsCache = docs;
    syncDocSectionButtons(state.activeDocSection);
    const searchQuery = (document.getElementById('docsSearchInput') as HTMLInputElement | null)?.value.trim() || '';
    updateWorkbenchTabBadges();
    await renderMarkdownWithMermaid(docs[state.activeDocSection] || docs.architectureMd || '', searchQuery);
    showToast('ok', `Generated ${docs.writtenFiles?.length || 5} project doc files.`);
  });
};

win.filterDocsContent = () => {
  const md = state.docsCache?.[state.activeDocSection] || state.docsCache?.architectureMd || '';
  if (!md) return;
  const searchQuery = (document.getElementById('docsSearchInput') as HTMLInputElement | null)?.value.trim() || '';
  void renderMarkdownWithMermaid(md, searchQuery);
};

win.copyActiveDocMarkdown = async () => {
  if (!state.docsCache && state.selectedRepoId) {
    await win.selectDocSection(state.activeDocSection || 'architectureMd');
  }
  const md = state.docsCache?.[state.activeDocSection] || state.docsCache?.architectureMd || '';
  if (!md) return showToast('warn', 'No generated documentation available to copy yet.');
  await navigator.clipboard.writeText(md);
  showToast('ok', `Copied ${DOC_SECTION_NAMES[state.activeDocSection] || 'Markdown'} to clipboard.`);
};

win.downloadActiveDocMarkdown = async () => {
  if (!state.docsCache && state.selectedRepoId) {
    await win.selectDocSection(state.activeDocSection || 'architectureMd');
  }
  const md = state.docsCache?.[state.activeDocSection] || state.docsCache?.architectureMd || '';
  if (!md) return showToast('warn', 'No generated documentation available to download yet.');
  const filename = DOC_SECTION_NAMES[state.activeDocSection] || 'ARCHITECTURE.md';
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  showToast('ok', `Downloaded ${filename}`);
};

win.exportDocsPdf = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  await withButtonLoading(btnEl, async () => {
    const out = document.getElementById('docsOutput');
    if (out && out.textContent?.trim()) {
      window.print();
      showToast('ok', 'Opened printable PDF view for current architecture documentation.');
      return;
    }
    showToast('info', 'Generating documentation before print export...');
    await win.selectDocSection(state.activeDocSection || 'architectureMd');
    window.print();
  });
};

win.explainArchitectureWithAi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api('/api/docs/explain', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId, section: state.activeDocSection || 'architectureMd' })
    });
    if (res.error) return showToast('err', res.error);
    const slot = document.getElementById('docsAiExplainSlot');
    if (slot) {
      slot.classList.remove('hidden');
      slot.innerHTML = `<div class="card form-stack">
        <div class="card-header">
          <span class="pill ${res.fallbackUsed ? 'pill-muted' : 'pill-accent'}">${res.fallbackUsed ? 'Structural Fallback Walkthrough' : `AI Architectural Walkthrough · ${res.tokensUsed || 0} tokens`}</span>
          <button type="button" class="btn btn-xs btn-ghost" onclick="document.getElementById('docsAiExplainSlot').classList.add('hidden')">Dismiss</button>
        </div>
        ${renderMarkdownChunkToHtml(String(res.explanation || ''))}
      </div>`;
    }
    showToast('ok', res.fallbackUsed ? 'Generated deterministic architectural walkthrough.' : 'AI architecture walkthrough ready.');
  });
};

win.loadMainAuditPageRank = async (btnEl?: HTMLElement | null) => {
  const box = document.getElementById('mainAuditPageRankBox');
  if (!box) return;
  if (!state.selectedRepoId) {
    box.innerHTML = '<div class="muted">Select a repository to rank high-centrality architectural modules.</div>';
    return;
  }
  const run = async () => {
    const res = await api(`/api/graph/${state.selectedRepoId}/pagerank?maxTokens=45000`).catch((err) => ({ error: String(err) }));
    if (res.error) {
      box.innerHTML = `<div class="muted">${escapeHtml(res.error)}</div>`;
      return;
    }
    const ranked = (res.ranked || []) as Array<{ file: string; score: number; inDegree: number; outDegree: number; exportedSymbols?: string[] }>;
    if (ranked.length === 0) {
      box.innerHTML = '<div class="muted">No indexed dependency hubs found yet. Run Scan Main Branch or refresh index.</div>';
      return;
    }
    box.innerHTML = `
      <div class="muted mono" style="margin-bottom:6px">Repomix Budgeted Selection: ${res.includedFiles || ranked.length} files (~${Number(res.estimatedTokens || 0).toLocaleString()} tokens)</div>
      <div class="md-table-wrap"><table class="mini-table">
        <thead><tr><th>Rank</th><th>Module File</th><th>PageRank</th><th>In/Out</th><th>Symbols</th></tr></thead>
        <tbody>
          ${ranked.slice(0, 15).map((r, i) => `
            <tr class="clickable" onclick="codepulseOpenFromDiagram('${escapeHtml(r.file.split('/').pop() || r.file)}')">
              <td class="mono">#${i + 1}</td>
              <td class="mono">${escapeHtml(r.file)}</td>
              <td class="mono">${Number(r.score || 0).toFixed(4)}</td>
              <td class="mono">${r.inDegree || 0}/${r.outDegree || 0}</td>
              <td class="muted">${escapeHtml((r.exportedSymbols || []).slice(0, 3).join(', '))}</td>
            </tr>`).join('')}
        </tbody>
      </table></div>`;
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};

win.refreshGitHookStatusUi = async () => {
  const box = document.getElementById('gitHookStatusBox');
  if (!box) return;
  if (!state.selectedRepoId) {
    box.textContent = 'Select a local repository to inspect .git/hooks.';
    return;
  }
  const res = await api(`/api/repos/${state.selectedRepoId}/hooks`).catch(() => null);
  if (!res || res.error) {
    box.textContent = res?.error || 'Unable to inspect .git/hooks.';
    return;
  }
  if (!res.hasGitDir) {
    box.textContent = 'No .git directory detected for this repository.';
    return;
  }
  box.textContent = `pre-commit: ${res.preCommitInstalled ? 'INSTALLED (0-token AST/secret guard)' : 'not installed'} | pre-push: ${res.prePushInstalled ? 'installed' : 'not installed'}`;
};

win.installGitHookUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/hooks`, { method: 'POST', body: JSON.stringify({ preCommit: true }) });
    if (res.error) return showToast('err', res.error);
    showToast('ok', `Installed Git hooks: ${(res.installed || []).join(', ') || 'pre-commit'}`);
    await win.refreshGitHookStatusUi();
  });
};

win.uninstallGitHookUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/hooks`, { method: 'DELETE' });
    if (res.error) return showToast('err', res.error);
    showToast('info', `Removed hooks: ${(res.removed || []).join(', ') || 'none'}`);
    await win.refreshGitHookStatusUi();
  });
};

win.loadRulesTabData = async () => {
  if (!state.selectedRepoId) return;
  const [ymlRes] = await Promise.all([
    api(`/api/repos/${state.selectedRepoId}/codepulse-yml`).catch(() => ({ content: '' })),
    win.refreshGitHookStatusUi()
  ]);
  const editor = document.getElementById('codepulseYmlEditor') as HTMLTextAreaElement | null;
  if (editor && ymlRes && typeof ymlRes.content === 'string') {
    editor.value = ymlRes.content;
  }
};

win.saveCodePulseYamlConfig = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  const editor = document.getElementById('codepulseYmlEditor') as HTMLTextAreaElement | null;
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/codepulse-yml`, {
      method: 'PUT',
      body: JSON.stringify({ content: editor?.value || '' })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'Saved .codepulse.yml architectural boundary rules.');
  });
};

win.checkArchitectureAndCycles = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  const box = document.getElementById('layerCyclesResult');
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/graph/${state.selectedRepoId}/architecture`).catch((err) => ({ error: String(err) }));
    if (!box) return;
    if (res.error) {
      box.innerHTML = `<div class="muted">${escapeHtml(res.error)}</div>`;
      return;
    }
    const cycles = (res.cycles || []) as Array<{ cycle: string[] }>;
    const violations = (res.violations || []) as Array<{ file: string; target: string; fromLayer: string; toLayer: string }>;
    box.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill ${cycles.length > 0 ? 'pill-warn' : 'pill-success'}">Circular Cycles: ${cycles.length}</span>
        <span class="pill ${violations.length > 0 ? 'pill-danger' : 'pill-success'}">Layer Boundary Violations: ${violations.length}</span>
      </div>
      ${cycles.length === 0 && violations.length === 0
        ? '<div class="muted">Zero circular dependencies or layer violations detected!</div>'
        : `${cycles.slice(0, 10).map((c) => `<div class="list-item mono">Cycle: ${escapeHtml((c.cycle || []).join(' → '))}</div>`).join('')}${violations.slice(0, 10).map((v) => `<div class="list-item mono">Violation (${escapeHtml(v.fromLayer)} → ${escapeHtml(v.toLayer)}): ${escapeHtml(v.file)} imports ${escapeHtml(v.target)}</div>`).join('')}`}`;
    showToast('ok', `Architecture check: ${cycles.length} cycles, ${violations.length} layer violations.`);
  });
};

win.runAstGrepUi = async (applyFixes: boolean, btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  const box = document.getElementById('astGrepResultsBox');
  await withButtonLoading(btnEl, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/ast-rules/run`, {
      method: 'POST',
      body: JSON.stringify({ applyFixes })
    }).catch((err) => ({ error: String(err) }));
    if (!box) return;
    if (res.error) {
      box.innerHTML = `<div class="muted">${escapeHtml(res.error)}</div>`;
      return;
    }
    const diags = (res.diagnostics || []) as Array<{ ruleId: string; severity: string; file: string; line: number; title: string; fix?: unknown }>;
    const fixedCount = Array.isArray(res.fixedFiles) ? res.fixedFiles.length : Number(res.fixedFiles || 0);
    box.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill pill-muted">Scanned Files: ${res.scannedFiles || 0}</span>
        <span class="pill ${diags.length > 0 ? 'pill-warn' : 'pill-success'}">AST Diagnostics: ${diags.length}</span>
        ${applyFixes ? `<span class="pill pill-success">Auto-Fixed Files: ${fixedCount}</span>` : ''}
      </div>
      ${diags.length === 0
        ? '<div class="muted">0 structural @ast-grep/napi violations matched.</div>'
        : diags.slice(0, 20).map((d) => `<div class="list-item"><div class="finding-top"><strong>${escapeHtml(d.title)}</strong><span class="pill pill-muted mono">${escapeHtml(d.ruleId)}</span></div><div class="muted mono">${escapeHtml(d.file)}:${d.line}</div></div>`).join('')}`;
    showToast('ok', applyFixes ? `Applied 0-token AST auto-fixes to ${fixedCount} file(s).` : `ast-grep scanned ${res.scannedFiles || 0} files (${diags.length} matches).`);
  });
};

win.loadMemoryRules = async (btnEl?: HTMLElement | null) => {
  const el = document.getElementById('memoryRulesList');
  if (!el) return;
  if (!state.selectedRepoId) { el.innerHTML = '<div class="muted">Select a repository with a local path to inspect memory rules.</div>'; return; }
  const run = async () => {
    const res = await api(`/api/memory/${state.selectedRepoId}`).catch(() => ({}));
    const rules = res.memory?.rules || [];
    el.innerHTML = rules.length === 0 ? '<div class="muted">No ignored patterns yet in .codepulse/memory.json.</div>' : rules.map((r: { id: string; ruleId?: string; titlePattern?: string; fingerprint?: string; filePattern?: string; reason?: string }) => `<div class="list-item"><div class="finding-top"><code class="mono">${escapeHtml(r.ruleId || r.titlePattern || r.fingerprint)}</code><button type="button" class="btn btn-sm btn-danger" onclick="deleteMemoryRule('${r.id}', this)">Remove</button></div><div class="muted">${escapeHtml(r.filePattern || '*')} — ${escapeHtml(r.reason || 'Suppressed')}</div></div>`).join('');
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};
win.deleteMemoryRule = async (ruleId: string, btnEl: HTMLElement | null) => { if (!state.selectedRepoId) return; await withButtonLoading(btnEl, async () => { await api(`/api/memory/${state.selectedRepoId}/${ruleId}`, { method: 'DELETE' }); showToast('info', 'Removed memory rule.'); await win.loadMemoryRules(); }); };

win.loadOutputRule = async () => {
  const id = state.selectedRepoId || 'default';
  const { rule } = await api(`/api/output-rules/${id}`);
  if (rule) {
    (document.getElementById('ruleExportDir') as HTMLInputElement).value = rule.exportDir;
    (document.getElementById('ruleTemplate') as HTMLInputElement).value = rule.filenameTemplate;
    (document.getElementById('ruleAutoSave') as HTMLInputElement).checked = rule.autoSave;
    (document.getElementById('rulePostGh') as HTMLInputElement).checked = rule.postGithubComments;
    (document.getElementById('ruleCommentPolicy') as HTMLSelectElement).value = rule.commentPolicy;
  }
};
const outForm = document.getElementById('outputRuleForm');
if (outForm) {
  outForm.onsubmit = async (e) => {
    e.preventDefault();
    const id = state.selectedRepoId || 'default';
    await api(`/api/output-rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        exportDir: (document.getElementById('ruleExportDir') as HTMLInputElement).value,
        filenameTemplate: (document.getElementById('ruleTemplate') as HTMLInputElement).value,
        autoSave: (document.getElementById('ruleAutoSave') as HTMLInputElement).checked,
        postGithubComments: (document.getElementById('rulePostGh') as HTMLInputElement).checked,
        commentPolicy: (document.getElementById('ruleCommentPolicy') as HTMLSelectElement).value
      })
    });
    showToast('ok', 'Output routing rule saved.');
  };
}

win.saveMultiHostTokens = async (btnEl: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const gitlabBaseUrl = (document.getElementById('settingsGitlabUrl') as HTMLInputElement | null)?.value.trim() || 'https://gitlab.com';
    const gitlabToken = (document.getElementById('settingsGitlabToken') as HTMLInputElement | null)?.value.trim() || undefined;
    const bitbucketBaseUrl = (document.getElementById('settingsBitbucketUrl') as HTMLInputElement | null)?.value.trim() || 'https://api.bitbucket.org/2.0';
    const bitbucketUsername = (document.getElementById('settingsBitbucketUser') as HTMLInputElement | null)?.value.trim() || undefined;
    const bitbucketToken = (document.getElementById('settingsBitbucketToken') as HTMLInputElement | null)?.value.trim() || undefined;
    const azureDevOpsBaseUrl = (document.getElementById('settingsAzureUrl') as HTMLInputElement | null)?.value.trim() || 'https://dev.azure.com';
    const azureDevOpsToken = (document.getElementById('settingsAzureToken') as HTMLInputElement | null)?.value.trim() || undefined;
    const giteaBaseUrl = (document.getElementById('settingsGiteaUrl') as HTMLInputElement | null)?.value.trim() || 'https://codeberg.org';
    const giteaToken = (document.getElementById('settingsGiteaToken') as HTMLInputElement | null)?.value.trim() || undefined;
    const res = await api('/api/settings/secrets', {
      method: 'POST',
      body: JSON.stringify({
        gitlabBaseUrl,
        gitlabToken,
        bitbucketBaseUrl,
        bitbucketUsername,
        bitbucketToken,
        azureDevOpsBaseUrl,
        azureDevOpsToken,
        giteaBaseUrl,
        giteaToken
      })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'All Git Forge credentials stored locally in .env Vault.');
    void loadForgesRegistryUi();
  });
};

win.loadRepoGroups = async () => {
  const listEl = document.getElementById('repoGroupsList');
  if (!listEl) return;
  const res = await api('/api/repos/groups').catch(() => ({ groups: [] }));
  const groups = res.groups || [];
  if (groups.length === 0) { listEl.textContent = 'No linked multi-repo groups yet.'; return; }
  listEl.replaceChildren();
  for (const g of groups) {
    const row = document.createElement('div');
    row.className = 'card row-gap';
    row.style.justifyContent = 'space-between';
    row.style.marginBottom = '6px';
    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = g.name;
    const meta = document.createElement('span');
    meta.className = 'muted mono';
    meta.textContent = ` (${g.repoIds.length} repos)`;
    info.appendChild(title); info.appendChild(meta);
    const radarBtn = document.createElement('button');
    radarBtn.type = 'button';
    radarBtn.className = 'btn btn-sm btn-secondary';
    radarBtn.textContent = 'Run Group Drift Radar';
    radarBtn.addEventListener('click', async () => {
      const rRes = await api(`/api/repos/groups/${g.id}/radar`, { method: 'POST', body: '{}' });
      showToast('info', `Group "${g.name}": ${rRes.findings?.length || 0} cross-repo drift finding(s).`);
    });
    row.appendChild(info); row.appendChild(radarBtn); listEl.appendChild(row);
  }
};

win.createRepoGroupPrompt = async (btnEl: HTMLElement | null) => {
  if ((state.repos || []).length < 2) return showToast('info', 'Connect at least 2 repositories first.');
  const name = await safePromptDialog('Enter Multi-Repo Group Name (e.g. fullstack-app):', 'fullstack-stack', {
    title: 'Create Multi-Repo Group',
    confirmText: 'Create Group'
  });
  if (!name?.trim()) return;
  await withButtonLoading(btnEl, async () => {
    const repoIds = state.repos.map((r) => r.id);
    const res = await api('/api/repos/groups', { method: 'POST', body: JSON.stringify({ name: name.trim(), repoIds }) });
    if (res.error) return showToast('err', res.error);
    await win.loadRepoGroups();
    showToast('ok', `Linked ${repoIds.length} repositories under "${name.trim()}".`);
  });
};

win.dismissStarPrompt = async (showNotice = false) => {
  state.starPromptDismissed = true;
  localStorage.setItem('codepulse_star_dismissed', '1');
  document.getElementById('starToastBanner')?.remove();
  await api('/api/settings', { method: 'PUT', body: JSON.stringify({ starPromptDismissed: true }) }).catch(() => undefined);
  if (showNotice) showToast('info', 'Thanks for using CodePulse!', 2000);
};

win.reviewPendingPr = async (btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const res = await api('/api/github/pending-prs/review', { method: 'POST', body: JSON.stringify({ all: true }) }); renderPendingPrBanner(res.pendingPrs || []); showToast('ok', `Queued ${res.enqueued || 0} PR review(s).`); await refreshJobs(); }); };
win.dismissPendingPrs = async (btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { await api('/api/github/pending-prs/dismiss', { method: 'POST', body: JSON.stringify({ all: true }) }); renderPendingPrBanner([]); }); };
win.pollGithubNow = async (btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const res = await api('/api/github/poll-now', { method: 'POST', body: '{}' }); if (res.error) return showToast('err', res.error); renderPendingPrBanner(res.pendingPrs || []); showToast('ok', `Synced ${res.polledRepos} GitHub repo(s): ${res.triggersCount || 0} trigger(s).`); await refreshJobs(); }); };

win.copyMcpConfig = async (kind: 'stdio' | 'http') => { await navigator.clipboard.writeText(getMcpConfigs()[kind]); renderMcpConfigBox(); showToast('ok', `Copied ${kind.toUpperCase()} MCP config.`); };
win.testMcpHealth = async (btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const res = await api('/api/mcp/health', { method: 'POST', body: '{}' }); mcpBridgeNeedsAttention = !res.ok; updateWorkbenchTabBadges(); const el = document.getElementById('mcpHealthStatus'); const txt = res.ok ? `Healthy · ${res.transport} (${res.endpoint}) · ${res.toolsCount} tools` : 'MCP Unavailable'; if (el) el.textContent = txt; showToast(res.ok ? 'ok' : 'err', txt); }); };
win.loadBridgePlatforms = async (btnEl?: HTMLElement | null) => {
  const run = async () => {
    renderMcpConfigBox();
    const { platforms } = await api('/api/bridge/detect');
    const detectedCount = (platforms || []).filter((p: { detected: boolean }) => p.detected).length;
    const configuredCount = (platforms || []).filter((p: { configured: boolean }) => p.configured).length;
    mcpBridgeNeedsAttention = detectedCount > 0 && configuredCount === 0;
    updateWorkbenchTabBadges();
    const listEl = document.getElementById('bridgeList');
    if (listEl) {
      listEl.innerHTML = (platforms || []).map((p: { displayName: string; configured: boolean; detected: boolean; configPath: string }) => `<div class="card"><div class="finding-top"><strong>${escapeHtml(p.displayName)}</strong><span class="pill ${p.configured ? 'pill-ok' : p.detected ? 'pill-accent' : 'pill-muted'}">${p.configured ? 'Connected' : p.detected ? 'Detected' : 'Not Found'}</span></div><div class="muted mono" style="margin-top:6px;word-break:break-all">${escapeHtml(p.configPath)}</div></div>`).join('');
    }
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
};
win.installAllDetectedAgents = async (btnEl: HTMLElement | null) => { await withButtonLoading(btnEl, async () => { const res = await api('/api/bridge/install', { method: 'POST', body: JSON.stringify({}) }); showToast('ok', `Configured ${res.results.filter((r: { action: string }) => r.action === 'installed').length} agent(s).`); await win.loadBridgePlatforms(); }); };

// Live SSE Streaming Chat Commander (with slash-command fast dispatch & @-mention autocomplete)
const chatInputEl = document.getElementById('chatInput') as HTMLInputElement | null;
const mentionMenu = document.getElementById('chatMentionPopover');
const MENTION_ITEMS = [
  { token: '@diff', desc: 'Pin current uncommitted git diff' },
  { token: '@finding', desc: 'Pin open security/logic findings' },
  { token: '@graph', desc: 'Pin PageRank architectural hub map' },
  { token: '@blast-radius', desc: 'Pin affected callers & dependents' },
  { token: '@trends', desc: 'Pin 30d Pulse Velocity metrics' },
  { token: '@symbol:', desc: 'Pin AST symbol definition & callers (e.g. @symbol:AuthService)' },
  { token: '@cve:', desc: 'Pin OSV CVE advisory & upgrade fix' },
  { token: '@file:', desc: 'Pin specific file (e.g. @file:src/index.ts)' }
];

win.insertChatMention = (tok: string) => {
  if (!chatInputEl) return;
  const val = chatInputEl.value;
  const replaced = val.replace(/@[A-Za-z0-9_.:/-]*$/, tok + (tok.endsWith(':') ? '' : ' '));
  chatInputEl.value = replaced;
  mentionMenu?.classList.add('hidden');
  chatInputEl.focus();
};

if (chatInputEl && mentionMenu) {
  chatInputEl.addEventListener('input', () => {
    const val = chatInputEl.value;
    const match = /@([A-Za-z0-9_.:/-]*)$/.exec(val);
    if (!match) {
      mentionMenu.classList.add('hidden');
      return;
    }
    const q = match[1]!.toLowerCase();
    const symSuggestions = (state.graphData.nodes || [])
      .slice(0, 6)
      .map((n) => ({ token: `@symbol:${n.name}`, desc: `AST ${n.kind} (${n.file}:${n.lineStart})` }));
    const hits = [...MENTION_ITEMS, ...symSuggestions].filter(
      (m) => m.token.toLowerCase().includes(q) || m.desc.toLowerCase().includes(q)
    );
    if (hits.length === 0) {
      mentionMenu.classList.add('hidden');
      return;
    }
    mentionMenu.innerHTML = hits
      .map(
        (m) => `<button type="button" class="mention-opt" onclick="insertChatMention('${escapeHtml(m.token)}')"><strong class="mono">${escapeHtml(m.token)}</strong><span class="muted">${escapeHtml(m.desc)}</span></button>`
      )
      .join('');
    mentionMenu.classList.remove('hidden');
  });
}

if (win.codepulseDesktop?.onDeepLink) {
  win.codepulseDesktop.onDeepLink((payload: { action: string; repo?: string; file?: string; mode?: string }) => {
    if (payload.action === 'settings') {
      void win.openSettingsModal('general');
    } else if (payload.action === 'sync-prs') {
      void win.pollGithubNow(null);
    } else if (payload.action === 'scan') {
      win.switchTab('findings');
      if (!payload.repo && state.selectedRepoId) {
        void win.runAction?.('directory', payload.mode || 'comprehensive', null);
      } else if (!payload.repo) {
        win.toggleScanConfigDrawer?.(true);
      }
    } else if (payload.action === 'open' && payload.file) {
      win.codepulseOpenFromDiagram(payload.file);
    }
  });
}

// Electron Desktop / Web Drop-a-Folder quick connect
document.body.addEventListener('dragover', (ev) => {
  if (ev.dataTransfer?.types?.includes('Files')) {
    ev.preventDefault();
  }
});
document.body.addEventListener('drop', async (ev) => {
  const files = ev.dataTransfer?.files;
  if (!files || files.length === 0) return;
  const f = files[0]!;
  const resolvedPath =
    win.codepulseDesktop?.getPathForFile?.(f) || ((f as unknown as { path?: string }).path || '').trim();
  if (!resolvedPath) return;
  ev.preventDefault();
  const res = await api('/api/repos', { method: 'POST', body: JSON.stringify({ localPath: resolvedPath }) }).catch((e) => ({
    error: String(e)
  }));
  if (res.error) return showToast('err', res.error);
  if (res.repo) {
    state.selectedRepoId = res.repo.id;
    showToast('ok', `Dropped & connected ${res.repo.name}`);
    await refreshAll();
  }
});

const chatForm = document.getElementById('chatForm');
if (chatForm) {
  chatForm.onsubmit = async (e) => {
    e.preventDefault();
    const input = document.getElementById('chatInput') as HTMLInputElement;
    const msg = input.value.trim();
    if (!msg) return;
    input.value = '';
    const hist = document.getElementById('chatHistory')!;
    const userEl = document.createElement('div');
    userEl.className = 'chat-msg user';
    userEl.textContent = msg;
    hist.appendChild(userEl);

    const botEl = document.createElement('div');
    botEl.className = 'chat-msg bot';
    hist.appendChild(botEl);

    const isExplicitScanIntent =
      /^(?:\/scan|\/review|\/audit|\/revalidate|(?:please\s+)?(?:run|start|launch|trigger)\s+(?:a\s+|an\s+)?(?:scan|review|audit|revalidate)|(?:scan|review|audit|revalidate)\s+(?:main|repo|repository|branch|pr|pull\s+request|local|directory|uncommitted|now)\b|افحص|شغّل\s*فحص|راجع\s*(?:الفرع|الطلب|المشروع))/i.test(msg);
    if (isExplicitScanIntent) {
      const res = await api('/api/chat', { method: 'POST', body: JSON.stringify({ message: msg, repoId: state.selectedRepoId }) });
      botEl.textContent = String(res.reply || '');
      await refreshJobs();
    } else {
      await streamChatSse(
        msg,
        state.selectedRepoId,
        (delta) => { botEl.textContent += delta; hist.scrollTop = hist.scrollHeight; },
        (fullText) => { if (!botEl.textContent) botEl.textContent = fullText; hist.scrollTop = hist.scrollHeight; }
      );
    }
    hist.scrollTop = hist.scrollHeight;
  };
}

// --- v3.1.6 Calm UI, SEO/GEO/Vitals Studio, 7 Power Features, Saved Report & Desktop Menu Handlers ---
win.setThemeFilter = setThemeFilter;
win.detectLocalModelsUi = detectLocalModelsUi;
win.testTelemetryConnectionUi = testTelemetryConnectionUi;
win.exportWorkspaceBackupUi = exportWorkspaceBackupUi;
win.restoreWorkspaceBackupUi = restoreWorkspaceBackupUi;
win.importAirGapBundleUi = importAirGapBundleUi;
win.prewarmEmbeddingsModelUi = prewarmEmbeddingsModelUi;
win.explainSimpleFromDiff = explainSimpleFromDiff;
win.toggleSplitDiffBehavioralSummary = toggleSplitDiffBehavioralSummary;

async function loadRepoConstitutionUi(): Promise<void> {
  const box = document.getElementById('constitutionRulesBox');
  if (!box || !state.selectedRepoId) return;
  const res = await api<{
    constitution?: { sources: string[]; rules: Array<{ id: string; title: string; severity: string; enabled: boolean; sourceFile: string; message: string }> };
  }>(`/api/constitution/${encodeURIComponent(state.selectedRepoId)}`).catch(() => ({ constitution: undefined }));
  const rules = res.constitution?.rules || [];
  if (rules.length === 0) {
    box.innerHTML = '<div class="muted">No rules compiled yet. Click "Sync from AGENTS.md / CLAUDE.md" to extract 0ms checks.</div>';
    return;
  }
  box.innerHTML = rules
    .map(
      (r) => `<div class="list-item row-gap" style="justify-content:space-between">
        <div>
          <strong>${escapeHtml(r.title)}</strong> <span class="pill pill-muted">${escapeHtml(r.sourceFile)}</span>
          <div class="muted" style="font-size:11.5px">${escapeHtml(r.message)}</div>
        </div>
        <label class="switch-control" data-tip="Enable or mute this Repo Constitution rule">
          <input type="checkbox" ${r.enabled ? 'checked' : ''} onchange="toggleConstitutionRuleUi('${escapeHtml(r.id)}', this.checked)" />
          <span class="switch-slider"></span>
        </label>
      </div>`
    )
    .join('');
}

win.syncRepoConstitutionUi = async (btnEl?: HTMLElement | null) => {
  const repoId = state.selectedRepoId;
  if (!repoId) return showToast('err', 'Select a local repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ constitution?: { rules: unknown[]; sources: string[] } }>(
      `/api/constitution/${encodeURIComponent(repoId)}/sync`,
      { method: 'POST', body: '{}' }
    );
    await loadRepoConstitutionUi();
    showToast('ok', `Compiled ${res.constitution?.rules?.length ?? 0} Constitution rules (${res.constitution?.sources?.length ?? 0} source files).`);
  });
};

win.toggleConstitutionRuleUi = async (ruleId: string, enabled: boolean) => {
  if (!state.selectedRepoId) return;
  await api(`/api/constitution/${encodeURIComponent(state.selectedRepoId)}/toggle`, {
    method: 'POST',
    body: JSON.stringify({ ruleId, enabled })
  });
  showToast('ok', `${ruleId} ${enabled ? 'enabled' : 'muted'}.`);
};

async function loadGuardrailHookStatusUi(): Promise<void> {
  const btn = document.getElementById('togglePreEditHooksBtn');
  if (!btn || !state.selectedRepoId) return;
  const res = await api<{ hooks?: Array<{ platform: string; installed: boolean }> }>(
    `/api/guard/hooks/${encodeURIComponent(state.selectedRepoId)}`
  ).catch(() => ({ hooks: [] }));
  const installedCount = (res.hooks || []).filter((h) => h.installed).length;
  btn.textContent = installedCount > 0 ? `Guardrail Hooks Active (${installedCount}/4) — Remove` : 'Install Pre-Edit AI Guardrail Hooks';
  btn.dataset.hooksInstalled = installedCount > 0 ? '1' : '0';
}

win.togglePreEditHooksUi = async (btnEl?: HTMLElement | null) => {
  const repoId = state.selectedRepoId;
  if (!repoId) return showToast('err', 'Select a local repository first.');
  const remove = btnEl?.dataset.hooksInstalled === '1';
  await withButtonLoading(btnEl, async () => {
    await api(`/api/guard/hooks/${encodeURIComponent(repoId)}/${remove ? 'remove' : 'install'}`, {
      method: 'POST',
      body: '{}'
    });
    await loadGuardrailHookStatusUi();
    showToast('ok', remove ? 'Removed Pre-Edit AI Guardrail hooks.' : 'Installed Pre-Edit AI Guardrail hooks for Claude Code, Cursor, Windsurf & Antigravity.');
  });
};

async function searchProjectBrainUi(btnEl?: HTMLElement | null): Promise<void> {
  const box = document.getElementById('projectBrainBox');
  const repoId = state.selectedRepoId;
  if (!box || !repoId) return;
  const q = (document.getElementById('brainSearchInput') as HTMLInputElement | null)?.value.trim() || '';
  const run = async () => {
    const res = await api<{ entries?: Array<{ id: string; kind: string; title: string; body: string; modulePath: string; outcome?: string }> }>(
      `/api/brain/${encodeURIComponent(repoId)}?q=${encodeURIComponent(q)}`
    ).catch(() => ({ entries: [] }));
    const entries = res.entries || [];
    box.innerHTML = entries.length === 0
      ? '<div class="muted">No Project Brain ADRs or learnings match yet. Record one below to persist across agent sessions.</div>'
      : entries
          .map(
            (e) => `<div class="list-item"><div class="finding-top"><strong>${escapeHtml(e.title)}</strong><span class="pill pill-muted">${escapeHtml(e.kind)}${e.outcome ? ` · ${escapeHtml(e.outcome)}` : ''}</span></div><div class="muted" style="font-size:12px">${escapeHtml(e.body)}</div></div>`
          )
          .join('');
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
}
win.searchProjectBrainUi = searchProjectBrainUi;

win.recordBrainAdrUi = async (btnEl?: HTMLElement | null) => {
  const repoId = state.selectedRepoId;
  if (!repoId) return showToast('err', 'Select a repository first.');
  const titleEl = document.getElementById('brainAdrTitleInput') as HTMLInputElement | null;
  const bodyEl = document.getElementById('brainAdrBodyInput') as HTMLInputElement | null;
  const title = titleEl?.value.trim() || '';
  const body = bodyEl?.value.trim() || '';
  if (!title || !body) return showToast('err', 'Enter both an ADR title and rationale.');
  await withButtonLoading(btnEl, async () => {
    await api(`/api/brain/${encodeURIComponent(repoId)}`, {
      method: 'POST',
      body: JSON.stringify({ kind: 'decision', title, body })
    });
    if (titleEl) titleEl.value = '';
    if (bodyEl) bodyEl.value = '';
    await searchProjectBrainUi();
    showToast('ok', 'Saved ADR to persistent SQLite FTS5 Project Brain.');
  });
};

win.runPrePrFlightCheckUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('err', 'Select a local repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ passed: boolean; summary: string; findings?: unknown[] }>('/api/pre-pr', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId })
    });
    logToRunnerTerminal(`Pre-PR Flight Check (${res.passed ? 'PASS' : 'BLOCKED'})`, res.summary, !res.passed);
    showToast(res.passed ? 'ok' : 'warn', res.summary);
  });
};

win.openBehavioralDiffSummaryUi = async () => {
  if (!state.selectedRepoId) return showToast('err', 'Select a local repository first.');
  const res = await api<{ summary: string; riskLevel: string; bullets?: string[] }>('/api/diff/behavioral', {
    method: 'POST',
    body: JSON.stringify({ repoId: state.selectedRepoId })
  });
  const txt = res.bullets?.length ? `${res.summary}\n${res.bullets.join('\n')}` : res.summary;
  logToRunnerTerminal(`Behavioral Diff (${res.riskLevel.toUpperCase()})`, txt, res.riskLevel === 'high');
  showToast(res.riskLevel === 'high' ? 'warn' : 'info', res.summary);
};

win.proveFindingUi = async (findingId: string, btnEl?: HTMLElement | null) => {
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ provenFixed?: boolean; redReproduced?: boolean; greenPassed?: boolean; runnerKind?: string; redTranscript?: string; greenTranscript?: string; error?: string }>(
      `/api/findings/${encodeURIComponent(findingId)}/prove`,
      { method: 'POST', body: '{}' }
    );
    if (res.error) return showToast('err', res.error);
    logToRunnerTerminal(
      `Red->Green Proof (${res.runnerKind || 'node:test'})`,
      `RED reproduced: ${res.redReproduced}\nGREEN passed: ${res.greenPassed}\n${res.greenTranscript || ''}`,
      !res.provenFixed
    );
    showToast(res.provenFixed ? 'ok' : 'warn', res.provenFixed ? 'Proven Fixed (RED -> GREEN verified!)' : 'Worktree proof ran — check Terminal transcript.');
    if (res.provenFixed) await refreshJobs();
  });
};
win.setSeoStudioSubMode = setSeoStudioSubMode;
win.copySeoGeneratedSnippet = copySeoGeneratedSnippet;
win.exportLastSeoHtmlReport = exportLastSeoHtmlReport;
win.runLiveSeoVitalsStudioUi = runLiveSeoVitalsStudioUi;
win.runCodeSeoGeoStudioUi = runCodeSeoGeoStudioUi;
win.loadSeoGeoHistoryUi = loadSeoGeoHistoryUi;
win.inspectSavedSeoRun = inspectSavedSeoRun;

win.closeAllDropdowns = () => {
  closeFloatingDropdown();
};
win.toggleSubMenu = (btnEl: HTMLElement, ev?: Event) => {
  ev?.stopPropagation();
  const wrap = btnEl.closest('.menu-sub-wrap');
  const panel = wrap?.querySelector('.menu-subpanel') as HTMLElement | null;
  if (!panel) return;
  const wasHidden = panel.classList.contains('hidden');
  document.querySelectorAll('.menu-subpanel').forEach((s) => s.classList.add('hidden'));
  if (wasHidden) {
    if (panel.id === 'menuThemeSub') syncViewMenuState();
    panel.classList.remove('hidden');
    const isRtl = document.documentElement.dir === 'rtl';
    const r = btnEl.getBoundingClientRect();
    const pw = panel.offsetWidth || 220;
    const ph = panel.offsetHeight || 220;
    const left = isRtl
      ? (r.left - pw - 4 >= 8 ? r.left - pw - 4 : Math.min(window.innerWidth - pw - 8, r.right + 4))
      : (r.right + pw + 8 > window.innerWidth ? Math.max(8, r.left - pw - 4) : r.right + 4);
    const top = r.top + ph + 8 > window.innerHeight ? Math.max(8, window.innerHeight - ph - 8) : r.top;
    panel.style.left = `${Math.round(left)}px`;
    panel.style.top = `${Math.round(top)}px`;
  }
};
win.toggleDropdownMenu = (menuId: string) => {
  if (menuId === 'menuViewDrop') syncViewMenuState();
  openFloatingDropdown(menuId);
};
win.openDiagnosticsDrawer = async () => {
  await win.openSettingsModal('advanced');
  const details = document.getElementById('diagnosticsFlightRecorderPanel') as HTMLDetailsElement | null;
  if (details) {
    details.open = true;
    details.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
};
document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape') {
    win.closeAllDropdowns();
  }
});

win.toggleSidebar = (force?: boolean) => {
  const collapsed = typeof force === 'boolean' ? !force : !document.body.classList.contains('sidebar-collapsed');
  document.body.classList.toggle('sidebar-collapsed', collapsed);
};

win.toggleZenMode = (force?: boolean) => {
  const next = typeof force === 'boolean' ? force : !document.body.classList.contains('zen-mode');
  document.body.classList.toggle('zen-mode', next);
  const btn = document.getElementById('zenModeBtn');
  if (btn) btn.classList.toggle('btn-primary', next);
  const chk = document.getElementById('settingsZenModeToggle') as HTMLInputElement | null;
  if (chk && chk.checked !== next) chk.checked = next;
};

win.toggleAiDrawer = (force?: boolean) => {
  const drawer = document.getElementById('aiAssistantDrawer');
  if (!drawer) return;
  const show = typeof force === 'boolean' ? force : !drawer.classList.contains('is-open');
  drawer.classList.remove('hidden');
  drawer.classList.toggle('is-open', show);
  drawer.setAttribute('aria-hidden', String(!show));
};

win.toggleScanConfigDrawer = (force?: boolean) => {
  const drawer = document.getElementById('scanConfigDrawer');
  if (!drawer) return;
  const show = typeof force === 'boolean' ? force : !drawer.classList.contains('is-open');
  drawer.classList.remove('hidden');
  drawer.classList.toggle('is-open', show);
  drawer.setAttribute('aria-hidden', String(!show));
};

win.exportJobHtml = async (jobId?: string | null, btnEl?: HTMLElement | null) => {
  const id = jobId || state.selectedJobId;
  if (!id) return showToast('warn', 'Run or select a scan first.');
  await withButtonLoading(btnEl || null, async () => {
    const res = await fetch(`/api/jobs/${encodeURIComponent(id)}/export-html`, {
      headers: state.authToken ? { Authorization: `Bearer ${state.authToken}` } : {}
    });
    if (!res.ok) return showToast('err', 'Failed to generate standalone HTML report.');
    const html = await res.text();
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `codepulse-report-${id.slice(0, 8)}.html`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1500);
    showToast('ok', 'Exported standalone offline HTML report.');
  });
};

win.openCiMedicModal = () => {
  const prInput = document.getElementById('ciMedicPrNumber') as HTMLInputElement | null;
  const launchPr = (document.getElementById('launchPrSelect') as HTMLSelectElement | null)?.value || '';
  if (prInput && !prInput.value && /^\d+$/.test(launchPr)) prInput.value = launchPr;
  safeShowModal('ciMedicModal');
};

win.runCiMedicUi = async (btnEl?: HTMLElement | null) => {
  const prNumber = Number((document.getElementById('ciMedicPrNumber') as HTMLInputElement | null)?.value || '0');
  if (!state.selectedRepoId || !prNumber) {
    return showToast('warn', 'Select a connected GitHub repo and enter a PR #.');
  }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api('/api/github/ci-medic', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId, prNumber })
    });
    const out = document.getElementById('ciMedicOutput');
    if (!out) return;
    if (res.error) {
      out.innerHTML = `<div class="banner warn-banner">${escapeHtml(String(res.error))}</div>`;
      return;
    }
    const failing = (res.failedChecks || []) as Array<{ name: string; conclusion: string; detailsUrl?: string; excerptLines?: string[] }>;
    out.innerHTML =
      `<div class="card"><strong>${escapeHtml(String(res.rootCauseSummary || 'Diagnosis ready'))}</strong>` +
      (failing.length === 0
        ? '<div class="muted" style="margin-top:6px">No failing workflow runs found on this PR.</div>'
        : failing
            .map(
              (r) => `<div class="list-item" style="margin-top:8px"><div class="finding-top"><strong>${escapeHtml(r.name)}</strong><span class="pill pill-danger">${escapeHtml(r.conclusion)}</span></div>${r.excerptLines?.length ? `<pre class="code-block" style="margin-top:6px">${escapeHtml(r.excerptLines.join('\n'))}</pre>` : ''}</div>`
            )
            .join('')) +
      (res.suggestedPatch ? `<div class="muted" style="margin-top:8px"><strong>Suggested Fix:</strong> ${escapeHtml(String(res.suggestedPatch))}</div>` : '') +
      '</div>';
  });
};

async function renderSavedReportPayload(payload: { filename: string; content: string; isPdf?: boolean; filePath?: string }): Promise<void> {
  const modal = document.getElementById('savedReportModal') as HTMLDialogElement | null;
  const titleEl = document.getElementById('savedReportTitle');
  const metaEl = document.getElementById('savedReportMeta');
  const bodyEl = document.getElementById('savedReportBody');
  if (!modal || !titleEl || !metaEl || !bodyEl) return;

  titleEl.textContent = `Saved Report: ${payload.filename}`;
  if (payload.isPdf) {
    metaEl.textContent = `PDF Document · ${payload.filename}`;
    bodyEl.innerHTML = `<div class="banner"><strong>PDF Document:</strong> ${escapeHtml(payload.filename)}${payload.filePath ? `<div class="muted mono" style="margin-top:6px">${escapeHtml(payload.filePath)}</div>` : ''}</div>`;
    safeShowModal(modal);
    return;
  }

  const parsed = await api('/api/reports/parse', {
    method: 'POST',
    body: JSON.stringify({ filename: payload.filename, content: payload.content || '' })
  }).catch(() => ({ kind: 'text', title: payload.filename }));

  metaEl.textContent = String(parsed.format ? `SBOM ${parsed.format} · ${parsed.componentCount || 0} components` : parsed.title || payload.filename);
  if (parsed.kind === 'html') {
    const iframe = document.createElement('iframe');
    iframe.setAttribute('sandbox', '');
    iframe.style.width = '100%';
    iframe.style.height = '58vh';
    iframe.style.border = '1px solid var(--border)';
    iframe.style.borderRadius = '8px';
    iframe.srcdoc = String(parsed.html || payload.content || '');
    bodyEl.innerHTML = '';
    bodyEl.appendChild(iframe);
  } else if (parsed.kind === 'markdown') {
    bodyEl.innerHTML = `<div class="card md-prose">${renderMarkdownChunkToHtml(String(parsed.markdown || payload.content || ''))}</div>`;
  } else if (parsed.kind === 'sarif' && Array.isArray(parsed.findings)) {
    const rows = parsed.findings as Array<{ rule_id: string; severity: string; title: string; file: string; line: number }>;
    metaEl.textContent = `SARIF v2.1.0 · ${parsed.totalCount ?? rows.length} finding(s)`;
    bodyEl.innerHTML = `<div class="card"><table class="hotspot-table"><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th></tr></thead><tbody>${rows
      .map(
        (r) => `<tr><td><span class="pill ${r.severity === 'high' ? 'pill-danger' : 'pill-warn'}">${escapeHtml(r.severity)}</span></td><td class="mono">${escapeHtml(r.rule_id)}</td><td class="mono">${escapeHtml(r.file)}:${r.line}</td><td>${escapeHtml(r.title)}</td></tr>`
      )
      .join('')}</tbody></table></div>`;
  } else if (parsed.kind === 'sbom' && Array.isArray(parsed.components)) {
    const comps = parsed.components as Array<{ name?: string; version?: string; versionInfo?: string }>;
    bodyEl.innerHTML = `<div class="card"><table class="hotspot-table"><thead><tr><th>Component</th><th>Version</th></tr></thead><tbody>${comps
      .map((c) => `<tr><td class="mono">${escapeHtml(c.name || '')}</td><td class="mono">${escapeHtml(c.version || c.versionInfo || '')}</td></tr>`)
      .join('')}</tbody></table></div>`;
  } else {
    bodyEl.innerHTML = `<pre class="code-block">${escapeHtml(String(payload.content || '').slice(0, 120000))}</pre>`;
  }
  safeShowModal(modal);
}

win.openSavedReportUi = async () => {
  if (win.codepulseDesktop?.openSavedReportDialog) {
    const picked = await win.codepulseDesktop.openSavedReportDialog();
    if (picked) await renderSavedReportPayload(picked);
    return;
  }
  safeShowModal('savedReportModal');
};

win.pickSavedReportFile = () => {
  if (win.codepulseDesktop?.openSavedReportDialog) {
    void win.openSavedReportUi();
    return;
  }
  document.getElementById('savedReportFileInput')?.click();
};

win.onSavedReportWebFile = async (ev: Event) => {
  const input = ev.target as HTMLInputElement | null;
  const f = input?.files?.[0];
  if (!f) return;
  const isPdf = f.name.toLowerCase().endsWith('.pdf');
  const content = isPdf ? '' : await f.text();
  await renderSavedReportPayload({ filename: f.name, content, isPdf });
  if (input) input.value = '';
};

win.loadRepoAutomationUi = async () => {
  const statusEl = document.getElementById('automationStatusLine');
  const watchEl = document.getElementById('watchEnabledToggle') as HTMLInputElement | null;
  const intervalEl = document.getElementById('scheduleIntervalSelect') as HTMLSelectElement | null;
  if (!state.selectedRepoId) {
    if (statusEl) statusEl.textContent = 'Select a local repository to enable Watch Mode or Scheduled Sweeps.';
    return;
  }
  const res = await api(`/api/repos/${state.selectedRepoId}/automation`).catch(() => null);
  const sch = res?.schedule;
  if (watchEl) watchEl.checked = Boolean(sch?.watchEnabled);
  if (intervalEl) intervalEl.value = String(sch?.intervalMinutes ?? 0);
  if (statusEl && sch) {
    statusEl.textContent = `Watch: ${sch.watchEnabled ? 'ACTIVE (1.5s debounce, 0-token fast)' : 'off'} | Schedule: ${sch.intervalMinutes > 0 ? `every ${sch.intervalMinutes} min` : 'manual'}${sch.nextRunAt ? ` | Next run: ${sch.nextRunAt}` : ''}`;
  }
};

win.saveRepoAutomationUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  const watchEnabled = Boolean((document.getElementById('watchEnabledToggle') as HTMLInputElement | null)?.checked);
  const intervalMinutes = Number((document.getElementById('scheduleIntervalSelect') as HTMLSelectElement | null)?.value || '0');
  await withButtonLoading(btnEl || null, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/automation`, {
      method: 'PUT',
      body: JSON.stringify({ watchEnabled, intervalMinutes, scanMode: 'fast' })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'Saved Watch Mode & Scheduled Sweep policy.');
    await win.loadRepoAutomationUi();
  });
};

win.loadCodePulseIgnoreUi = async () => {
  const chipsEl = document.getElementById('ignorePatternsChips');
  const rawEl = document.getElementById('ignoreRawTextarea') as HTMLTextAreaElement | null;
  if (!state.selectedRepoId) return;
  const res = await api(`/api/repos/${state.selectedRepoId}/ignore`).catch(() => null);
  if (!res || res.error) return;
  const patterns = (res.patterns || []) as string[];
  if (rawEl) rawEl.value = patterns.join('\n');
  if (chipsEl) {
    chipsEl.innerHTML =
      patterns.length === 0
        ? '<span class="muted">No .codepulseignore rules defined yet.</span>'
        : patterns
            .map(
              (p) => `<span class="ignore-chip"><span>${escapeHtml(p)}</span><button type="button" class="btn btn-xs btn-ghost" onclick="removeCodePulseIgnorePatternUi('${escapeHtml(p)}')">×</button></span>`
            )
            .join('');
  }
};

win.addCodePulseIgnorePatternUi = async () => {
  const inp = document.getElementById('newIgnorePatternInput') as HTMLInputElement | null;
  const rawEl = document.getElementById('ignoreRawTextarea') as HTMLTextAreaElement | null;
  const pat = inp?.value.trim() || '';
  if (!pat || !rawEl) return;
  const lines = rawEl.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (!lines.includes(pat)) lines.push(pat);
  rawEl.value = lines.join('\n') + '\n';
  if (inp) inp.value = '';
  await win.saveCodePulseIgnoreUi(null);
};

win.removeCodePulseIgnorePatternUi = async (pattern: string) => {
  const rawEl = document.getElementById('ignoreRawTextarea') as HTMLTextAreaElement | null;
  if (!rawEl) return;
  rawEl.value =
    rawEl.value
      .split(/\r?\n/)
      .filter((l) => l.trim() !== pattern)
      .join('\n') + '\n';
  await win.saveCodePulseIgnoreUi(null);
};

win.saveCodePulseIgnoreUi = async (btnEl?: HTMLElement | null) => {
  if (!state.selectedRepoId) return showToast('warn', 'Select a repository first.');
  const rawEl = document.getElementById('ignoreRawTextarea') as HTMLTextAreaElement | null;
  const patterns = (rawEl?.value || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('#'));
  await withButtonLoading(btnEl || null, async () => {
    const res = await api(`/api/repos/${state.selectedRepoId}/ignore`, {
      method: 'PUT',
      body: JSON.stringify({ patterns })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', `Saved ${(res.patterns || []).length} .codepulseignore exclusion(s).`);
    await win.loadCodePulseIgnoreUi();
  });
};

if (win.codepulseDesktop?.onOpenReportFile) {
  win.codepulseDesktop.onOpenReportFile((payload: { filename: string; content: string; isPdf?: boolean; filePath?: string }) => {
    void renderSavedReportPayload(payload);
  });
}

if (win.codepulseDesktop?.onWorkerCrashed) {
  win.codepulseDesktop.onWorkerCrashed((payload: { code: number; attempt: number; maxAttempts: number; exhausted?: boolean }) => {
    const msg = payload.exhausted
      ? `CodePulse Engine stopped unexpectedly (exit ${payload.code}). Automatic restart limit reached.`
      : `CodePulse Engine restarted automatically after unexpected exit (${payload.attempt}/${payload.maxAttempts}).`;
    showToast('err', msg);
  });
}

if (win.codepulseDesktop?.onMenuAction) {
  win.codepulseDesktop.onMenuAction((action: string) => {
    if (action.startsWith('tab:')) return win.switchTab(action.slice(4));
    if (action.startsWith('settings:')) return void win.openSettingsModal(action.slice(9));
    if (action.startsWith('switch-theme:')) return setTheme(action.slice(13));
    if (action.startsWith('switch-lang:')) return setLanguage(action.slice(12));
    if (action.startsWith('open-job:')) {
      state.selectedJobId = action.slice(9);
      win.switchTab('findings');
      return void win.renderSelectedJob();
    }
    switch (action) {
      case 'open-settings':
        void win.openSettingsModal('general');
        break;
      case 'open-backup':
        void win.openSettingsModal('privacy');
        break;
      case 'open-local-repo':
        document.getElementById('addRepoBtn')?.click();
        break;
      case 'open-git-url':
      case 'git-url':
        win.openGitUrlModal();
        break;
      case 'connect-github':
        win.openOnboardingWizard(2);
        break;
      case 'scan-full':
        void win.runAction('directory', 'comprehensive');
        break;
      case 'scan-exhaustive':
        void win.runAction('main_full', 'comprehensive', null, 'exhaustive_fortress');
        break;
      case 'scan-test-suite':
        void win.runAction('directory', 'test-suite');
        break;
      case 'scan-local':
      case 'new-scan':
        void win.runAction('local_uncommitted', 'debate');
        break;
      case 'scan-main':
        void win.runAction('main_full', 'deep');
        break;
      case 'scan-seo-code':
        win.switchTab('seoGeo');
        setSeoStudioSubMode('code');
        break;
      case 'open-seo-live':
        win.switchTab('seoGeo');
        setSeoStudioSubMode('live');
        break;
      case 'gen-docs':
        void win.generateDocsAction();
        break;
      case 'ci-medic':
        win.openCiMedicModal();
        break;
      case 'revalidate':
        void win.revalidateAction();
        break;
      case 'install-hook':
        win.switchTab('rules');
        void win.installGitHookUi();
        break;
      case 'find-in-view': {
        const graphActive = document.getElementById('tab-graph')?.classList.contains('active');
        const targetSearch = document.getElementById(graphActive ? 'graphSearchInput' : 'findingsSearchInput') as HTMLInputElement | null;
        if (targetSearch && targetSearch.offsetParent !== null) {
          targetSearch.focus();
          targetSearch.select();
        } else {
          win.openCommandPalette();
        }
        break;
      }
      case 'cmd-palette':
        win.openCommandPalette();
        break;
      case 'toggle-sidebar':
        win.toggleSidebar();
        break;
      case 'toggle-zen':
        win.toggleZenMode();
        break;
      case 'toggle-ai-drawer':
        win.toggleAiDrawer();
        break;
      case 'toggle-runner':
        toggleRunnerDrawer();
        break;
      case 'export-md':
        if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
        else void win.exportJobMd(state.selectedJobId, null);
        break;
      case 'export-pdf':
        if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
        else void win.exportJobPdf(state.selectedJobId, null);
        break;
      case 'export-sarif':
        if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
        else void downloadSarif(state.selectedJobId);
        break;
      case 'export-html':
        void win.exportJobHtml(null, null);
        break;
      case 'export-sbom':
      case 'export-sbom-cdx':
        void exportSbomFromTrendsUi(null, 'cyclonedx');
        break;
      case 'export-sbom-spdx':
        void exportSbomFromTrendsUi(null, 'spdx');
        break;
      case 'help:spotlight-tour':
        startSpotlightTour(0);
        break;
      case 'open-whats-new':
        win.openWhatsNewModal?.();
        break;
      case 'check-updates':
        void win.checkUpdatesFromMenu();
        break;
    }
  });
  win.codepulseDesktop.notifyRendererReady?.();
}

registerKeyboardShortcuts({
  openCommandPalette: () => win.openCommandPalette(),
  openSettingsModal: (pane) => win.openSettingsModal(pane),
  autofixFinding: (id) => win.autofixFinding(id),
  generateTestsForFinding: (f, id) => win.generateTestsForFinding(f, id),
  suppressToBaseline: (id) => suppressToBaseline(id),
  switchTab: (tab) => win.switchTab(tab),
  toggleSidebar: () => win.toggleSidebar(),
  toggleZenMode: (force) => win.toggleZenMode(force),
  toggleAiDrawer: () => win.toggleAiDrawer(),
  toggleTerminal: () => toggleRunnerDrawer(),
  openSavedReportUi: () => void win.openSavedReportUi(),
  openGitUrlModal: () => win.openGitUrlModal(),
  setSeoStudioSubMode: (mode) => setSeoStudioSubMode(mode),
  runFullAudit: () => void win.runAction('directory', 'comprehensive'),
  closeAllDropdowns: () => win.closeAllDropdowns()
});

win.runSelectiveRetestUi = runSelectiveRetestUi;
win.runVerifyRuntimeUi = runVerifyRuntimeUi;
win.openPrReceiptModal = openPrReceiptModal;
win.submitTerminalPrompt = submitTerminalPrompt;
win.runTerminalCommandChip = runTerminalCommandChip;
win.onSoundFxUiChanged = onSoundFxUiChanged;
win.onSoundFxPresetSelected = onSoundFxPresetSelected;
win.onSettingsZenToggleChanged = onSettingsZenToggleChanged;
win.clearCacheStorageUi = clearCacheStorageUi;
win.purgeScanHistoryUi = purgeScanHistoryUi;
win.factoryResetAppUi = factoryResetAppUi;
win.previewSoundFxUi = previewSoundFxUi;
win.loadForgesRegistryUi = loadForgesRegistryUi;
win.testForgeConnectionUi = testForgeConnectionUi;
win.startSpotlightTour = startSpotlightTour;
win.stopSpotlightTour = stopSpotlightTour;
win.toggleRunnerMinimize = toggleRunnerMinimize;
win.adjustQuickUiScale = adjustQuickUiScale;
win.setQuickUiScale = setQuickUiScale;
win.setQuickUiDensity = setQuickUiDensity;
win.toggleQuickSoundFx = toggleQuickSoundFx;
win.toggleQuickReducedMotion = toggleQuickReducedMotion;
win.setFindingsLayoutMode = setFindingsLayoutMode;
win.setFindingsTableSort = setFindingsTableSort;
win.setFindingsTableFilter = setFindingsTableFilter;
win.proveExploitForFindingUi = proveExploitForFindingUi;
win.previewScheduleCronUi = previewScheduleCronUi;
win.saveRepoScheduleUi = saveRepoScheduleUi;
win.loadPrTriageWorkspaceUi = loadPrTriageWorkspaceUi;
win.reviewPendingPrNotice = reviewPendingPrNotice;
win.runCrossLayerOracleUi = runCrossLayerOracleUi;
win.loadRopaPiiMapUi = loadRopaPiiMapUi;
win.runMigrationReplayUi = runMigrationReplayUi;
win.runFinOpsCicdLlmUi = runFinOpsCicdLlmUi;
win.correlateIncidentUi = correlateIncidentUi;
win.verifyTicketCriteriaUi = verifyTicketCriteriaUi;
win.applyTeamLicenseUi = applyTeamLicenseUi;
win.recordTeamOverrideUi = recordTeamOverrideUi;
win.testTeamAlertsUi = testTeamAlertsUi;
win.downloadDiagnosticBundleUi = downloadDiagnosticBundleUi;
win.openLogsFolderUi = openLogsFolderUi;

win.runMenuRoleOrAction = async (action: string) => {
  if (action.startsWith('role:')) {
    const role = action.slice(5);
    if (role === 'open-saved-report') return void win.openSavedReportUi();
    if (win.codepulseDesktop?.triggerRoleAction) {
      await win.codepulseDesktop.triggerRoleAction(role);
      return;
    }
    if (role === 'reload') location.reload();
    return;
  }
  switch (action) {
    case 'export-md':
      if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
      else void win.exportJobMd(state.selectedJobId, null);
      break;
    case 'export-html':
      void win.exportJobHtml(null, null);
      break;
    case 'export-pdf':
      if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
      else void win.exportJobPdf(state.selectedJobId, null);
      break;
    case 'export-sarif':
      if (!state.selectedJobId) showToast('warn', 'Run or select a scan first.');
      else void downloadSarif(state.selectedJobId);
      break;
    case 'toggle-runner':
      toggleRunnerDrawer();
      break;
    case 'find-in-view': {
      const graphActive = document.getElementById('tab-graph')?.classList.contains('active');
      const targetSearch = document.getElementById(graphActive ? 'graphSearchInput' : 'findingsSearchInput') as HTMLInputElement | null;
      if (targetSearch && targetSearch.offsetParent !== null) {
        targetSearch.focus();
        targetSearch.select();
      } else {
        win.openCommandPalette();
      }
      break;
    }
  }
};

if (win.codepulseDesktop?.isDesktop) {
  document.body.classList.add('desktop-frameless');
  const winCtrls = document.getElementById('desktopWindowControls');
  winCtrls?.classList.remove('hidden');
  document.getElementById('winMinBtn')?.addEventListener('click', () => void win.codepulseDesktop.windowMinimize?.());
  const maxBtn = document.getElementById('winMaxBtn');
  const syncMaxGlyph = (isMax: boolean) => {
    if (maxBtn) {
      maxBtn.innerHTML = isMax ? '&#x2750;' : '&#x25A1;';
      maxBtn.title = isMax ? 'Restore Down' : 'Maximize';
    }
  };
  maxBtn?.addEventListener('click', async () => {
    const nextMax = await win.codepulseDesktop.windowToggleMaximize?.();
    syncMaxGlyph(Boolean(nextMax));
  });
  document.getElementById('winCloseBtn')?.addEventListener('click', () => void win.codepulseDesktop.windowClose?.());
  win.codepulseDesktop.windowIsMaximized?.().then((m: boolean) => syncMaxGlyph(Boolean(m))).catch(() => undefined);
  win.codepulseDesktop.onWindowMaximized?.((m: boolean) => syncMaxGlyph(Boolean(m)));
}

installFrontendFlightHooks();
bindFlightRecorderViewerUi();
bindAdvancedDiagnosticsUi();
document.getElementById('settingsModal')?.addEventListener('close', () => {
  stopFlightRecorderStream();
});

applyTheme(state.theme);
if (restoreSavedOklchTheme()) {
  renderThemeSwatchGrid();
}
applyLang(renderUpdateState);
if (localStorage.getItem('codepulse_particles_enabled') === '1') {
  void toggleAmbientParticlesUi(true, state.theme);
}
restoreSidebarAccordionFromLocalCache();
initGlobalOverlayDismissHandlers();
initCustomSelects();
initHoverTooltips();
bindTerminalPromptKeys();

// Nielsen Heuristics: dismiss any open modal ONLY on true backdrop clicks outside the modal box
document.querySelectorAll<HTMLDialogElement>('dialog.modal').forEach((dlg) => {
  dlg.addEventListener('click', (ev) => {
    if (ev.target !== dlg) return;
    const r = dlg.getBoundingClientRect();
    const inside = ev.clientX >= r.left && ev.clientX <= r.right && ev.clientY >= r.top && ev.clientY <= r.bottom;
    if (!inside) {
      if (dlg.id === 'onboardingModal') void win.finishOnboardingLater();
      else dlg.close();
    }
  });
});

// Privacy-First Client Crash Telemetry Hook (throttled, strips paths/PII server-side, opt-in cloud)
let clientCrashCount = 0;
const forwardClientError = (component: string, message: string, errorCode?: string) => {
  if (clientCrashCount >= 5 || !message) return;
  clientCrashCount++;
  void api('/api/telemetry/client-error', {
    method: 'POST',
    body: JSON.stringify({ component, message: message.slice(0, 400), errorCode })
  }).catch(() => undefined);
};
window.addEventListener('error', (ev) => {
  forwardClientError('web-ui', ev.message || 'Unhandled window error', 'UI_ERROR');
});
window.addEventListener('unhandledrejection', (ev) => {
  const msg = ev.reason instanceof Error ? ev.reason.message : String(ev.reason || 'Unhandled rejection');
  forwardClientError('web-ui', msg, 'UI_REJECTION');
});

void refreshAll();
connectWs();
