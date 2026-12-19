import { api, showToast, withButtonLoading } from './api';
import { setCustomShortcuts } from './keyboard';
import { safeConfirmDialog, safePromptDialog, safeShowModal } from './modal-manager';
import {
  applyGeneratedOklchTheme,
  clearSavedOklchTheme,
  generateAccessibleThemeFromSeed,
  getSavedOklchTheme,
  restoreSavedOklchTheme
} from './theme-oklch';
import { initSortableFallbackList, toggleAmbientParticlesUi } from './ux-enhancements';
import {
  SOUND_FX_PRESETS,
  getSoundFxConfig,
  loadSoundFxConfig,
  normalizeSoundPreset,
  playSoundFx,
  setSoundFxConfig,
  type SoundFxEvent
} from './sound-fx';
import { THEMES_CATALOG, escapeHtml, getI18nBundle, isLightThemeId, state, t } from './types';

let themeFilterMode: 'all' | 'dark' | 'light' = 'all';

export function syncAutoReviewPrToggleBtn(enabled: boolean): void {
  const btn = document.getElementById('autoReviewPrToggleBtn');
  if (btn) {
    btn.classList.toggle('is-on', enabled);
    btn.textContent = enabled ? 'Auto-Review PRs: ON' : 'Auto-Review PRs: OFF';
    btn.setAttribute('aria-pressed', String(enabled));
  }
  const menuPill = document.getElementById('menuAutoReviewState');
  if (menuPill) {
    menuPill.classList.toggle('is-on', enabled);
    menuPill.textContent = enabled ? 'ON' : 'OFF';
  }
}

export function syncPrAuthorPreviewBadges(postsAs?: string, isBot?: boolean): void {
  const label = postsAs ? `Posts as: ${postsAs}` : 'Posts as: Not signed in';
  for (const id of ['launchPrAuthorBadge', 'settingsGhAuthorPreviewBadge']) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.textContent = label;
    el.className = `pill ${isBot ? 'pill-ok' : 'pill-muted'} mono`;
  }
}

export function renderViewThemeSubmenu(): void {
  const sub = document.getElementById('menuThemeSub');
  if (!sub) return;
  sub.replaceChildren();
  for (const th of THEMES_CATALOG) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `menu-theme-item ${state.theme === th.id ? 'active' : ''}`;
    btn.dataset.themeId = th.id;
    btn.title = `${th.label} (${th.mode})`;
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      void setTheme(th.id);
      const drop = document.getElementById('menuViewDrop');
      drop?.classList.add('hidden');
      sub.classList.add('hidden');
    });
    const lbl = document.createElement('span');
    lbl.textContent = th.label;
    const dots = document.createElement('span');
    dots.className = 'theme-swatch-dots';
    for (const hex of th.colors) {
      const dot = document.createElement('span');
      dot.className = 'theme-dot';
      dot.style.background = hex;
      dots.appendChild(dot);
    }
    btn.appendChild(lbl);
    btn.appendChild(dots);
    sub.appendChild(btn);
  }
}

export function syncViewMenuState(): void {
  const scaleSel = document.getElementById('settingsUiScale') as HTMLSelectElement | null;
  const scaleNum = Math.max(0.85, Math.min(1.25, Number(scaleSel?.value || '1') || 1));
  const resetBtn = document.getElementById('viewZoomResetBtn');
  if (resetBtn) {
    resetBtn.textContent = `${Math.round(scaleNum * 100)}%`;
    resetBtn.classList.toggle('active', Math.abs(scaleNum - 1) < 0.01);
  }
  const density = ((document.getElementById('settingsUiDensity') as HTMLSelectElement | null)?.value === 'compact') ? 'compact' : 'cozy';
  document.getElementById('viewDensityCozyBtn')?.classList.toggle('active', density === 'cozy');
  document.getElementById('viewDensityCompactBtn')?.classList.toggle('active', density === 'compact');

  const themeMeta = THEMES_CATALOG.find((x) => x.id === state.theme);
  const themeLbl = document.getElementById('menuActiveThemeLabel');
  if (themeLbl) themeLbl.textContent = themeMeta ? `· ${themeMeta.label}` : '';
  renderViewThemeSubmenu();

  const sfx = getSoundFxConfig();
  const sfxPill = document.getElementById('viewSoundStatePill');
  if (sfxPill) {
    sfxPill.textContent = sfx.enabled ? 'ON' : 'MUTED';
    sfxPill.classList.toggle('is-on', sfx.enabled);
  }
  const reduced = Boolean((document.getElementById('settingsReducedMotion') as HTMLInputElement | null)?.checked);
  const motPill = document.getElementById('viewMotionStatePill');
  if (motPill) {
    motPill.textContent = reduced ? 'ON' : 'OFF';
    motPill.classList.toggle('is-on', reduced);
  }
}

export function setQuickUiScale(targetScale: number): void {
  const clamped = Math.round(Math.max(0.85, Math.min(1.25, targetScale)) * 20) / 20;
  const sel = document.getElementById('settingsUiScale') as HTMLSelectElement | null;
  if (sel) {
    const valStr = String(Number(clamped.toFixed(2)));
    if (!Array.from(sel.options).some((o) => o.value === valStr)) {
      const opt = document.createElement('option');
      opt.value = valStr;
      opt.textContent = `${Math.round(clamped * 100)}%`;
      sel.appendChild(opt);
    }
    sel.value = valStr;
  }
  applyAppearancePrefs();
  void api('/api/settings', { method: 'PUT', body: JSON.stringify({ uiScale: clamped }) }).catch(() => undefined);
}

export function adjustQuickUiScale(delta: number): void {
  const sel = document.getElementById('settingsUiScale') as HTMLSelectElement | null;
  const cur = Number(sel?.value || '1') || 1;
  setQuickUiScale(cur + delta);
}

export function setQuickUiDensity(density: 'cozy' | 'compact'): void {
  const sel = document.getElementById('settingsUiDensity') as HTMLSelectElement | null;
  if (sel) sel.value = density;
  applyAppearancePrefs();
  void api('/api/settings', { method: 'PUT', body: JSON.stringify({ uiDensity: density }) }).catch(() => undefined);
}

export function toggleQuickSoundFx(): void {
  const cur = getSoundFxConfig();
  const nextEnabled = !cur.enabled;
  const next = setSoundFxConfig({ ...cur, enabled: nextEnabled }, true);
  const sfxChk = document.getElementById('settingsSoundFxEnabled') as HTMLInputElement | null;
  if (sfxChk) sfxChk.checked = next.enabled;
  syncViewMenuState();
  void api('/api/settings', { method: 'PUT', body: JSON.stringify({ soundFx: next }) }).catch(() => undefined);
  if (next.enabled) playSoundFx('done', { forcePreview: true });
}

export function toggleQuickReducedMotion(): void {
  const chk = document.getElementById('settingsReducedMotion') as HTMLInputElement | null;
  const nextVal = !(chk?.checked ?? document.documentElement.classList.contains('reduced-motion'));
  if (chk) chk.checked = nextVal;
  applyAppearancePrefs();
  void api('/api/settings', { method: 'PUT', body: JSON.stringify({ reducedMotion: nextVal }) }).catch(() => undefined);
}

export function onQuickAiProviderChanged(): void {
  const prov = (document.getElementById('quickAiProvider') as HTMLSelectElement | null)?.value || 'gemini';
  populateModelDropdown('quickAiProvider', 'quickAiModel');
  const keyInput = document.getElementById('quickAiApiKey') as HTMLInputElement | null;
  if (keyInput) {
    keyInput.placeholder =
      prov === 'pollinations-free' || prov === 'ollama' || prov === 'lmstudio'
        ? 'No key required for this provider'
        : 'Paste single AI API key...';
  }
}

export function setThemeFilter(mode: 'all' | 'dark' | 'light'): void {
  themeFilterMode = mode;
  document.querySelectorAll<HTMLElement>('.theme-filter-btn').forEach((b) => {
    b.classList.toggle('btn-primary', b.dataset.tfilter === mode);
    b.classList.toggle('btn-ghost', b.dataset.tfilter !== mode);
  });
  renderThemeSwatchGrid();
}

export function renderThemeSwatchGrid(): void {
  const wrap = document.getElementById('themeSwatchGrid');
  if (!wrap) return;
  wrap.replaceChildren();
  const visible = THEMES_CATALOG.filter((th) => themeFilterMode === 'all' || th.mode === themeFilterMode);
  for (const th of visible) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `theme-swatch-card ${state.theme === th.id ? 'active' : ''}`;
    btn.dataset.themeId = th.id;
    btn.title = `${th.label} (${th.mode})`;
    btn.addEventListener('click', () => {
      void setTheme(th.id);
    });
    const dots = document.createElement('div');
    dots.className = 'theme-swatch-dots';
    for (const hex of th.colors) {
      const dot = document.createElement('span');
      dot.className = 'theme-dot';
      dot.style.background = hex;
      dots.appendChild(dot);
    }
    const lbl = document.createElement('span');
    lbl.textContent = th.label;
    btn.appendChild(dots);
    btn.appendChild(lbl);
    wrap.appendChild(btn);
  }
  const savedOklch = getSavedOklchTheme();
  let customMode: 'dark' | 'light' =
    savedOklch?.mode ?? (isLightThemeId(state.theme) || isLightThemeId(document.documentElement.getAttribute('data-theme') || '') ? 'light' : 'dark');

  const customRow = document.createElement('div');
  customRow.className = 'row-gap';
  customRow.style.cssText = 'grid-column: 1 / -1; margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); flex-wrap: wrap;';
  const colorInp = document.createElement('input');
  colorInp.type = 'color';
  colorInp.id = 'oklchSeedPicker';
  colorInp.value = savedOklch?.seed || '#3b82f6';
  colorInp.title = 'Seed color for OKLCH WCAG AA Theme Generator';

  const modeBtn = document.createElement('button');
  modeBtn.type = 'button';
  modeBtn.id = 'oklchModeToggleBtn';
  modeBtn.className = 'btn btn-xs btn-secondary';
  modeBtn.textContent = customMode === 'light' ? 'Light Mode' : 'Dark Mode';
  modeBtn.title = 'Toggle Dark/Light polarity for OKLCH generated theme';

  const contrastBadge = document.createElement('span');
  contrastBadge.id = 'oklchContrastBadge';
  contrastBadge.className = 'pill pill-muted mono';
  contrastBadge.textContent = savedOklch ? `AA ${savedOklch.contrastRatio}:1` : 'Custom Palette';

  const applyCustomFromSeed = () => {
    const generated = generateAccessibleThemeFromSeed(colorInp.value, customMode);
    applyGeneratedOklchTheme(generated, true);
    contrastBadge.textContent = `AA ${generated.contrastRatio}:1${generated.isAchromatic ? ' · Mono' : ''}`;
    showToast('ok', `Applied WCAG AA OKLCH theme (contrast ${generated.contrastRatio}:1).`);
  };

  modeBtn.onclick = () => {
    customMode = customMode === 'dark' ? 'light' : 'dark';
    modeBtn.textContent = customMode === 'light' ? 'Light Mode' : 'Dark Mode';
    applyCustomFromSeed();
  };

  const genBtn = document.createElement('button');
  genBtn.type = 'button';
  genBtn.id = 'applyOklchThemeBtn';
  genBtn.className = 'btn btn-xs btn-secondary';
  genBtn.textContent = '1-Click OKLCH WCAG AA Theme';
  genBtn.onclick = applyCustomFromSeed;

  const resetOklchBtn = document.createElement('button');
  resetOklchBtn.type = 'button';
  resetOklchBtn.id = 'resetOklchThemeBtn';
  resetOklchBtn.className = 'btn btn-xs btn-ghost';
  resetOklchBtn.textContent = 'Reset Custom';
  resetOklchBtn.onclick = () => {
    clearSavedOklchTheme();
    applyTheme(state.theme);
  };
  const particleChkLabel = document.createElement('label');
  particleChkLabel.className = 'toggle-pill';
  const particleChk = document.createElement('input');
  particleChk.type = 'checkbox';
  particleChk.id = 'ambientParticlesToggle';
  particleChk.checked = localStorage.getItem('codepulse_particles_enabled') === '1';
  particleChk.onchange = () => void toggleAmbientParticlesUi(particleChk.checked, state.theme, { userInitiated: true });
  const pTxt = document.createElement('span');
  pTxt.textContent = 'Ambient Particles';
  particleChkLabel.append(particleChk, pTxt);
  customRow.append(colorInp, modeBtn, genBtn, contrastBadge, resetOklchBtn, particleChkLabel);
  wrap.appendChild(customRow);
}

export function applyTheme(theme: string): void {
  const validIds = THEMES_CATALOG.map((x) => x.id);
  const valid = validIds.includes(theme) ? theme : 'obsidian';
  state.theme = valid;
  document.documentElement.setAttribute('data-theme', valid);
  localStorage.setItem('codepulse_theme', valid);
  const sel = document.getElementById('settingsThemeSelect') as HTMLSelectElement | null;
  if (sel) sel.value = valid;
  renderThemeSwatchGrid();
  syncViewMenuState();
  if (localStorage.getItem('codepulse_particles_enabled') === '1') {
    void toggleAmbientParticlesUi(true, valid);
  }
}

export async function setTheme(nextTheme: string, persist = true): Promise<void> {
  clearSavedOklchTheme();
  applyTheme(nextTheme);
  if (persist) {
    const desk = (globalThis as unknown as { codepulseDesktop?: { setDesktopPrefs?: (p: Record<string, unknown>) => Promise<unknown> } }).codepulseDesktop;
    await Promise.all([
      desk?.setDesktopPrefs?.({ theme: state.theme }).catch(() => undefined),
      api('/api/settings', {
        method: 'PUT',
        body: JSON.stringify({ theme: state.theme })
      }).catch(() => undefined)
    ]);
    showToast('ok', `Theme switched to ${state.theme}.`, 2500);
  }
}

export function applyLang(onRenderUpdate?: (u: Record<string, unknown>) => void): void {
  const { I18N, LOCALE_META } = getI18nBundle();
  if (!I18N[state.lang]) state.lang = 'en';
  const meta = LOCALE_META[state.lang] || LOCALE_META.en;
  document.documentElement.lang = state.lang;
  document.documentElement.dir = meta.dir;

  const settingsSel = document.getElementById('settingsLangSelect') as HTMLSelectElement | null;
  if (settingsSel) settingsSel.value = state.lang;
  const wizSel = document.getElementById('wizLangSelect') as HTMLSelectElement | null;
  if (wizSel) wizSel.value = state.lang;

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (!key) return;
    const val = t(key);
    if (!val) return;
    if (el.children.length > 0) {
      for (const node of Array.from(el.childNodes)) {
        if (node.nodeType === Node.TEXT_NODE && node.textContent?.trim()) {
          node.textContent = `${val} `;
          return;
        }
      }
      return;
    }
    el.textContent = val;
  });

  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (!key) return;
    const val = t(key);
    if (val) el.setAttribute('placeholder', val);
  });

  if (state.lastUpdateState && onRenderUpdate) {
    onRenderUpdate(state.lastUpdateState);
  }
}

export async function setLanguage(nextLang: string, persist = true): Promise<void> {
  const { I18N } = getI18nBundle();
  state.lang = I18N[nextLang] ? nextLang : 'en';
  localStorage.setItem('codepulse_lang', state.lang);
  applyLang();
  if (persist) {
    const desk = (globalThis as unknown as { codepulseDesktop?: { setDesktopPrefs?: (p: Record<string, unknown>) => Promise<unknown> } }).codepulseDesktop;
    await Promise.all([
      desk?.setDesktopPrefs?.({ language: state.lang }).catch(() => undefined),
      api('/api/settings', {
        method: 'PUT',
        body: JSON.stringify({ language: state.lang })
      }).catch(() => undefined)
    ]);
  }
}

// Settings fields the user edited while an async `loadSettings()` fetch was in flight must never be
// overwritten by the (now stale) server snapshot when the response lands (e.g. modal opened -> instant edit).
const userTouchedSettingIds = new Set<string>();

export async function loadSettings(onReload?: () => Promise<void>): Promise<void> {
  userTouchedSettingIds.clear();
  const s = await api('/api/settings');
  if (s.language) {
    await setLanguage(s.language, false);
  }
  if (s.theme) {
    applyTheme(s.theme);
    if (restoreSavedOklchTheme()) {
      renderThemeSwatchGrid();
    }
  }
  if (s.sidebarAccordions && typeof s.sidebarAccordions === 'object') {
    for (const [secId, isCollapsed] of Object.entries(s.sidebarAccordions as Record<string, boolean>)) {
      const sec = document.getElementById(secId);
      if (!sec) continue;
      sec.classList.toggle('collapsed', Boolean(isCollapsed));
      const btn = sec.querySelector<HTMLButtonElement>('.sidebar-collapse-btn');
      const caret = sec.querySelector('.acc-caret');
      if (btn) btn.setAttribute('aria-expanded', String(!isCollapsed));
      if (caret) caret.textContent = isCollapsed ? '▸' : '▾';
      localStorage.setItem(`codepulse_sidebar_acc_${secId}`, isCollapsed ? '1' : '0');
    }
  }
  const setVal = (id: string, v: string | number) => {
    if (userTouchedSettingIds.has(id)) return;
    const el = document.getElementById(id) as HTMLInputElement | HTMLSelectElement | null;
    if (el) el.value = String(v);
  };
  const setChk = (id: string, v: unknown) => {
    if (userTouchedSettingIds.has(id)) return;
    const el = document.getElementById(id) as HTMLInputElement | null;
    if (el) el.checked = Boolean(v);
  };

  const setProviderVal = (id: string, rawProv: string) => {
    if (userTouchedSettingIds.has(id)) return;
    const el = document.getElementById(id) as HTMLSelectElement | null;
    if (!el) return;
    el.dataset.desiredProvider = rawProv;
    const validIds = new Set(Array.from(el.options).map((o) => o.value));
    const resolved = resolveUiProviderAlias(rawProv, validIds);
    el.value = resolved || rawProv;
  };
  setProviderVal('dialProvider', s.provider || 'pollinations-free');
  populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', s.model);
  setProviderVal('quickAiProvider', s.provider || 'pollinations-free');
  populateModelDropdown('quickAiProvider', 'quickAiModel', undefined, s.model);
  setVal('dialFastModel', s.fastModel || '');
  setVal('dialBaseUrl', s.baseUrl || '');
  setVal('dialBudgetWarn', s.tokenBudgetWarnUsd ?? 2);
  setVal('settingsMaxTokensPerJob', s.maxTokensPerJob ?? 0);
  setChk('settingsPrivacyFirewall', s.privacyFirewall !== false);
  setChk('settingsPollinationsAck', s.pollinationsPrivacyAcknowledged);
  setVal('settingsFallbackProvider', s.fallbackProvider || '');
  setVal('settingsFallbackModel', s.fallbackModel || '');

  state.aiProfiles = Array.isArray(s.profiles) ? s.profiles : [];
  state.activeProfileId = String(s.activeProfileId || '');
  state.pollinationsAck = Boolean(s.pollinationsPrivacyAcknowledged);
  state.airGapMode = Boolean(s.airGapMode);
  renderAiProfileSelectors();
  togglePollinationsNoticeUi(s.provider || 'gemini');

  setVal('wizProvider', s.provider || 'gemini');
  populateModelDropdown('wizProvider', 'wizModel', 'wizCustomModel', s.model);

  setVal('settingsThemeSelect', s.theme || state.theme);
  setVal('settingsLangSelect', s.language || state.lang);
  setVal('settingsUiScale', s.uiScale ?? 1);
  setVal('settingsUiDensity', s.uiDensity || 'cozy');
  setVal('settingsDefaultExportFormat', s.defaultExportFormat || 'html');
  setChk('settingsAutoSwitchFindings', Boolean(s.autoSwitchFindings));
  setChk('settingsConfirmClearScans', s.confirmClearScans !== false);
  setChk('settingsReducedMotion', s.reducedMotion);
  setVal('settingsDiffFontSize', s.diffFontSize ?? 13);
  setVal('settingsDiffTabSize', s.diffTabSize ?? 2);
  setChk('settingsDiffWordWrap', s.diffWordWrap);
  setVal('settingsDiffContextLines', s.diffContextLines ?? 4);
  setVal('settingsDiffDefaultMode', s.diffDefaultMode || 'split');
  setChk('settingsAutoExpandHigh', Boolean(s.autoExpandHighFindings));
  setChk('settingsCollapseLow', s.collapseLowFindings !== false);
  setChk('settingsZenModeToggle', typeof document !== 'undefined' && document.body.classList.contains('zen-mode'));
  applyAppearancePrefs();

  setVal('wizLangSelect', s.language || state.lang);
  setChk('wizTelemetryOptIn', s.telemetryOptIn);
  if (s.onboardingState && typeof s.onboardingState === 'object') {
    state.onboardingState = {
      completed: Boolean(s.onboardingState.completed ?? s.consentCompleted),
      deferred: Boolean(s.onboardingState.deferred),
      pillDismissed: Boolean(s.onboardingState.pillDismissed),
      currentStep: Number(s.onboardingState.currentStep ?? 0),
      steps: {
        ai: s.onboardingState.steps?.ai ?? 'pending',
        github: s.onboardingState.steps?.github ?? 'pending',
        target: s.onboardingState.steps?.target ?? 'pending',
        privacy: s.onboardingState.steps?.privacy ?? 'pending',
        tour: s.onboardingState.steps?.tour ?? 'pending'
      }
    };
  } else {
    state.onboardingState.completed = Boolean(s.consentCompleted);
  }
  setVal('settingsCloseAction', s.closeAction || 'tray');
  setChk('settingsOpenAtLogin', s.openAtLogin);
  setVal('settingsConcurrency', s.concurrency ?? 4);
  setChk('settingsHwAccel', s.hwAccel !== false);
  setChk('settingsAutoCleanTemp', s.autoCleanTempClones !== false);
  setVal('settingsProxyUrl', s.proxyUrl || '');
  setVal('settingsAiTimeoutSec', s.aiTimeoutSec ?? 90);
  setChk('settingsAirGapMode', s.airGapMode);
  setChk('settingsCheckUpdatesStartup', s.checkUpdatesOnStartup !== false);
  setChk('settingsAutoDownload', s.autoDownloadUpdates);
  setChk('settingsPushNotifications', !Boolean(s.muteNotifications));
  setVal('settingsPollSeconds', s.pollSeconds ?? 60);
  setVal('settingsBotBrokerUrl', s.botBrokerUrl || '');
  syncPrAuthorPreviewBadges(s.githubPostsAs, Boolean(s.githubIsBotIdentity));
  const autoPrEnabled = s.autoScanOpenPrsOnPoll === true;
  setChk('settingsAutoScanPrs', autoPrEnabled);
  syncAutoReviewPrToggleBtn(autoPrEnabled);
  setChk('settingsIncludeSeoGeo', s.includeSeoGeo !== false);
  setChk('settingsEnableOsv', s.enableOsv !== false);
  setChk('settingsEnableRadar', s.enableRadar !== false);
  setChk('settingsAutofixDefault', s.autofixDefault);
  setChk('settingsTelemetryOptIn', s.telemetryOptIn);
  setChk('toggleAutofix', s.autofixDefault);
  setVal('settingsGitlabUrl', s.gitlabBaseUrl || 'https://gitlab.com');
  setVal('settingsBitbucketUrl', s.bitbucketBaseUrl || 'https://api.bitbucket.org/2.0');
  setVal('settingsAzureUrl', s.azureDevOpsBaseUrl || 'https://dev.azure.com');
  setVal('settingsGiteaUrl', s.giteaBaseUrl || 'https://codeberg.org');

  if (s.stageRouting && typeof s.stageRouting === 'object') {
    setVal('settingsRouteDiscovery', s.stageRouting.discoveryProfileId || '');
    setVal('settingsRouteVerifier', s.stageRouting.verifierProfileId || '');
    setVal('settingsRouteAutofix', s.stageRouting.autofixProfileId || '');
  }
  if (Array.isArray(s.fallbackChain)) {
    setVal('settingsFallbackChain', s.fallbackChain.join(', '));
  }

  const sfx = s.soundFx && typeof s.soundFx === 'object' ? setSoundFxConfig(s.soundFx, true) : loadSoundFxConfig();
  setChk('settingsSoundFxEnabled', sfx.enabled);
  setChk('settingsPushNotifications', sfx.desktopNotifications !== false && !Boolean(s.muteNotifications));
  setVal('settingsSoundFxPreset', normalizeSoundPreset(sfx.preset));
  setVal('settingsSoundFxVolume', sfx.volume);
  const volLbl = document.getElementById('soundFxVolLabel');
  if (volLbl) volLbl.textContent = `${sfx.volume}%`;
  setChk('settingsSoundFxFocusGuard', sfx.focusGuard);
  setChk('settingsSoundMuteTour', Boolean(sfx.muteTourClicks || sfx.events?.tour === false));
  setChk('settingsSoundEvtStarted', sfx.events?.started !== false);
  setChk('settingsSoundEvtDone', sfx.events?.done !== false);
  setChk('settingsSoundEvtIssue', sfx.events?.issue !== false);
  setChk('settingsSoundEvtError', sfx.events?.error !== false);
  setChk('settingsSoundEvtPr', sfx.events?.pr_detected !== false);
  setChk('settingsSoundEvtFix', sfx.events?.autofix_ready !== false);
  setChk('settingsPopupEvtStarted', Boolean(sfx.popupEvents?.started));
  setChk('settingsPopupEvtDone', sfx.popupEvents?.done !== false);
  setChk('settingsPopupEvtIssue', sfx.popupEvents?.issue !== false);
  setChk('settingsPopupEvtError', sfx.popupEvents?.error !== false);
  setChk('settingsPopupEvtPr', sfx.popupEvents?.pr_detected !== false);
  setChk('settingsPopupEvtFix', sfx.popupEvents?.autofix_ready !== false);
  if ((s as { shortcuts?: Record<string, string> }).shortcuts) {
    setCustomShortcuts((s as { shortcuts?: Record<string, string> }).shortcuts, true);
  }

  const activePacks = new Set(s.compliancePacks || []);
  document.querySelectorAll<HTMLInputElement>('.compliance-pack-chk').forEach((chk) => {
    chk.checked = activePacks.has(chk.value);
  });
  state.starPromptDismissed = Boolean(s.starPromptDismissed || localStorage.getItem('codepulse_star_dismissed'));
  state.consentCompleted = Boolean(s.consentCompleted);

  const vaultEl = document.getElementById('vaultStatus');
  if (vaultEl) {
    vaultEl.textContent = `AI Key: ${s.hasApiKey ? s.maskedKey : 'Not set'} · GitHub: ${s.hasGithubToken ? s.maskedGithubToken : 'Not set'} · Firewall: ${s.privacyFirewall !== false ? 'ON' : 'OFF'}${s.airGapMode ? ' · AIR-GAP' : ''}`;
  }
  clearSettingsDirty();
  bindSettingsAutoSave();
  syncViewMenuState();
  void loadStorageHealthUi();
  void loadForgesRegistryUi();
  if (onReload) await onReload();
}

export function onSoundFxUiChanged(): void {
  const getChk = (id: string, fb = true) => {
    const el = document.getElementById(id) as HTMLInputElement | null;
    return el ? el.checked : fb;
  };
  const preset = normalizeSoundPreset((document.getElementById('settingsSoundFxPreset') as HTMLSelectElement | null)?.value || 'chime');
  const vol = Number((document.getElementById('settingsSoundFxVolume') as HTMLInputElement | null)?.value || '65');
  const volLbl = document.getElementById('soundFxVolLabel');
  if (volLbl) volLbl.textContent = `${vol}%`;
  const muteTour = getChk('settingsSoundMuteTour', false);
  const pushEnabled = getChk('settingsPushNotifications', true);
  if (pushEnabled && typeof Notification !== 'undefined' && Notification.permission === 'default') {
    void Notification.requestPermission().catch(() => undefined);
  }
  setSoundFxConfig({
    enabled: getChk('settingsSoundFxEnabled', true),
    desktopNotifications: pushEnabled,
    preset,
    volume: vol,
    focusGuard: getChk('settingsSoundFxFocusGuard', false),
    muteTourClicks: muteTour,
    events: {
      started: getChk('settingsSoundEvtStarted', true),
      done: getChk('settingsSoundEvtDone', true),
      issue: getChk('settingsSoundEvtIssue', true),
      error: getChk('settingsSoundEvtError', true),
      pr_detected: getChk('settingsSoundEvtPr', true),
      autofix_ready: getChk('settingsSoundEvtFix', true),
      tour: !muteTour
    },
    popupEvents: {
      started: getChk('settingsPopupEvtStarted', false),
      done: getChk('settingsPopupEvtDone', true),
      issue: getChk('settingsPopupEvtIssue', true),
      error: getChk('settingsPopupEvtError', true),
      pr_detected: getChk('settingsPopupEvtPr', true),
      autofix_ready: getChk('settingsPopupEvtFix', true)
    }
  });
  markSettingsDirty(true);
}

export function onSoundFxPresetSelected(): void {
  onSoundFxUiChanged();
  const preset = normalizeSoundPreset((document.getElementById('settingsSoundFxPreset') as HTMLSelectElement | null)?.value || 'chime');
  const meta = SOUND_FX_PRESETS.find((p) => p.id === preset);
  playSoundFx(meta?.previewEvent ?? 'done', { forcePreview: true });
}

export function previewSoundFxUi(ev: SoundFxEvent): void {
  onSoundFxUiChanged();
  playSoundFx(ev, { forcePreview: true });
}

export async function loadForgesRegistryUi(btnEl?: HTMLElement | null): Promise<void> {
  const grid = document.getElementById('forgeStatusGrid');
  if (!grid) return;
  const run = async () => {
    const res = await api<{
      forges?: Array<{
        id: string;
        displayName: string;
        connected: boolean;
        maskedToken?: string;
        baseUrl?: string;
        guide?: { requiredScopes: string[]; tokenUrlHint: string; botNotes: string };
      }>;
    }>('/api/forges').catch(() => ({ forges: [] }));
    const list = res.forges || [];
    if (list.length === 0) {
      grid.innerHTML = '<div class="muted">Forge status unavailable.</div>';
      return;
    }
    grid.innerHTML = list
      .map(
        (f) => `
      <div class="forge-card">
        <div class="finding-top">
          <strong>${escapeHtml(f.displayName)}</strong>
          <span class="pill ${f.connected ? 'pill-ok' : 'pill-muted'}">${f.connected ? (f.maskedToken || 'Connected') : 'Not configured'}</span>
        </div>
        <div class="muted">${escapeHtml(f.guide?.botNotes || '')}</div>
        <div class="muted mono" style="font-size:11px">Scopes: ${escapeHtml((f.guide?.requiredScopes || []).join(', '))}</div>
      </div>`
      )
      .join('');
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
}

export async function testForgeConnectionUi(forge: string, btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const map: Record<string, { urlId: string; tokId: string; userId?: string }> = {
      gitlab: { urlId: 'settingsGitlabUrl', tokId: 'settingsGitlabToken' },
      bitbucket: { urlId: 'settingsBitbucketUrl', tokId: 'settingsBitbucketToken', userId: 'settingsBitbucketUser' },
      'azure-devops': { urlId: 'settingsAzureUrl', tokId: 'settingsAzureToken' },
      gitea: { urlId: 'settingsGiteaUrl', tokId: 'settingsGiteaToken' }
    };
    const m = map[forge];
    const baseUrl = m ? ((document.getElementById(m.urlId) as HTMLInputElement | null)?.value.trim() || undefined) : undefined;
    const token = m ? ((document.getElementById(m.tokId) as HTMLInputElement | null)?.value.trim() || undefined) : undefined;
    const username = m?.userId ? ((document.getElementById(m.userId) as HTMLInputElement | null)?.value.trim() || undefined) : undefined;
    const res = await api<{ ok: boolean; identity?: { handle: string; instanceUrl: string }; error?: string }>('/api/forges/test', {
      method: 'POST',
      body: JSON.stringify({ forge, baseUrl, token, username })
    });
    if (!res.ok) return showToast('err', `${forge}: ${res.error || 'Connection test failed'}`);
    showToast('ok', `${forge} verified as ${res.identity?.handle || 'connected'} (${res.identity?.instanceUrl || ''}).`);
    void loadForgesRegistryUi();
  });
}

let settingsAutoSaveTimer: ReturnType<typeof setTimeout> | null = null;
let settingsAutoSaveBound = false;

const NON_AUTOSAVE_IDS = new Set([
  'settingsSearchInput',
  'vaultAiKey',
  'vaultGhToken',
  'settingsGitlabToken',
  'settingsBitbucketToken',
  'settingsBitbucketUser',
  'settingsAzureToken',
  'settingsGiteaToken',
  'restoreBackupFileInput',
  'dialProfileName',
  'settingsZenModeToggle',
  'settingsSoundFxPreset',
  'settingsSoundFxEnabled',
  'settingsPushNotifications',
  'settingsSoundFxVolume',
  'settingsSoundFxFocusGuard',
  'settingsSoundMuteTour',
  'settingsSoundEvtStarted',
  'settingsSoundEvtDone',
  'settingsSoundEvtIssue',
  'settingsSoundEvtError',
  'settingsSoundEvtPr',
  'settingsSoundEvtFix',
  'settingsPopupEvtStarted',
  'settingsPopupEvtDone',
  'settingsPopupEvtIssue',
  'settingsPopupEvtError',
  'settingsPopupEvtPr',
  'settingsPopupEvtFix'
]);

function setSaveStatusPill(status: 'saving' | 'saved' | 'error'): void {
  if (status === 'error') {
    showToast('warn', 'Could not persist settings — check server/storage permissions and retry.', 3500);
  }
}

export function buildSettingsPayload(): Record<string, unknown> {
  const getVal = (id: string, fallback: string) =>
    (document.getElementById(id) as HTMLInputElement | HTMLSelectElement | null)?.value ?? fallback;
  const getChk = (id: string) => Boolean((document.getElementById(id) as HTMLInputElement | null)?.checked);
  return {
    theme: getVal('settingsThemeSelect', state.theme),
    language: getVal('settingsLangSelect', state.lang),
    uiScale: Number(getVal('settingsUiScale', '1')),
    uiDensity: getVal('settingsUiDensity', 'cozy'),
    defaultExportFormat: getVal('settingsDefaultExportFormat', 'html'),
    autoSwitchFindings: getChk('settingsAutoSwitchFindings'),
    confirmClearScans: getChk('settingsConfirmClearScans'),
    reducedMotion: getChk('settingsReducedMotion'),
    diffFontSize: Number(getVal('settingsDiffFontSize', '13')),
    diffTabSize: Number(getVal('settingsDiffTabSize', '2')),
    diffWordWrap: getChk('settingsDiffWordWrap'),
    diffContextLines: Number(getVal('settingsDiffContextLines', '4')),
    diffDefaultMode: getVal('settingsDiffDefaultMode', 'split'),
    autoExpandHighFindings: getChk('settingsAutoExpandHigh'),
    collapseLowFindings: getChk('settingsCollapseLow'),
    hwAccel: getChk('settingsHwAccel'),
    autoCleanTempClones: getChk('settingsAutoCleanTemp'),
    proxyUrl: getVal('settingsProxyUrl', '').trim(),
    aiTimeoutSec: Number(getVal('settingsAiTimeoutSec', '90')),
    airGapMode: getChk('settingsAirGapMode'),
    pollinationsPrivacyAcknowledged: getChk('settingsPollinationsAck'),
    concurrency: Number(getVal('settingsConcurrency', '4')),
    pollSeconds: Number(getVal('settingsPollSeconds', '60')),
    closeAction: getVal('settingsCloseAction', 'tray'),
    openAtLogin: getChk('settingsOpenAtLogin'),
    checkUpdatesOnStartup: getChk('settingsCheckUpdatesStartup'),
    autoDownloadUpdates: getChk('settingsAutoDownload'),
    muteNotifications: (document.getElementById('settingsPushNotifications') as HTMLInputElement | null)?.checked === false,
    includeSeoGeo: getChk('settingsIncludeSeoGeo'),
    enableOsv: getChk('settingsEnableOsv'),
    enableRadar: getChk('settingsEnableRadar'),
    privacyFirewall: getChk('settingsPrivacyFirewall'),
    maxTokensPerJob: Number(getVal('settingsMaxTokensPerJob', '0')),
    fallbackProvider: getVal('settingsFallbackProvider', ''),
    fallbackModel: getVal('settingsFallbackModel', ''),
    stageRouting: {
      discoveryProfileId: getVal('settingsRouteDiscovery', ''),
      verifierProfileId: getVal('settingsRouteVerifier', ''),
      autofixProfileId: getVal('settingsRouteAutofix', '')
    },
    fallbackChain: getVal('settingsFallbackChain', '')
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean),
    soundFx: getSoundFxConfig(),
    botBrokerUrl: getVal('settingsBotBrokerUrl', '').trim(),
    autoScanOpenPrsOnPoll: getChk('settingsAutoScanPrs'),
    autofixDefault: getChk('settingsAutofixDefault'),
    telemetryOptIn: getChk('settingsTelemetryOptIn'),
    compliancePacks: Array.from(document.querySelectorAll<HTMLInputElement>('.compliance-pack-chk:checked')).map((el) => el.value)
  };
}

export async function flushSettingsAutoSave(): Promise<void> {
  if (settingsAutoSaveTimer) {
    clearTimeout(settingsAutoSaveTimer);
    settingsAutoSaveTimer = null;
  }
  setSaveStatusPill('saving');
  try {
    const res = await api<{ error?: string }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(buildSettingsPayload())
    });
    if (res?.error) {
      setSaveStatusPill('error');
      return;
    }
    applyAppearancePrefs();
    setSaveStatusPill('saved');
  } catch {
    setSaveStatusPill('error');
  }
}

export function bindSettingsAutoSave(): void {
  if (settingsAutoSaveBound) return;
  const modal = document.getElementById('settingsModal');
  if (!modal) return;
  settingsAutoSaveBound = true;
  const handler = (ev: Event) => {
    const target = ev.target as HTMLElement | null;
    if (target?.id) userTouchedSettingIds.add(target.id);
    if (!target || NON_AUTOSAVE_IDS.has(target.id)) return;
    if (!(target instanceof HTMLInputElement || target instanceof HTMLSelectElement || target instanceof HTMLTextAreaElement)) {
      return;
    }
    const immediate = ev.type === 'change' && (target instanceof HTMLSelectElement || target.type === 'checkbox');
    markSettingsDirty(immediate);
  };
  modal.addEventListener('change', handler);
  modal.addEventListener('input', handler);
}

export function markSettingsDirty(immediate = false): void {
  setSaveStatusPill('saving');
  if (settingsAutoSaveTimer) clearTimeout(settingsAutoSaveTimer);
  settingsAutoSaveTimer = setTimeout(() => {
    settingsAutoSaveTimer = null;
    void flushSettingsAutoSave();
  }, immediate ? 20 : 280);
}

export function clearSettingsDirty(): void {
  setSaveStatusPill('saved');
}

export function onSettingsZenToggleChanged(enabled: boolean): void {
  const win = window as unknown as { toggleZenMode?: (force?: boolean) => void };
  win.toggleZenMode?.(enabled);
}

export function applyAppearancePrefs(): void {
  const scale = (document.getElementById('settingsUiScale') as HTMLSelectElement | null)?.value || '1';
  const density = (document.getElementById('settingsUiDensity') as HTMLSelectElement | null)?.value || 'cozy';
  const diffFont = (document.getElementById('settingsDiffFontSize') as HTMLInputElement | null)?.value || '13';
  const tabSize = (document.getElementById('settingsDiffTabSize') as HTMLSelectElement | null)?.value || '2';
  const reduced = Boolean((document.getElementById('settingsReducedMotion') as HTMLInputElement | null)?.checked);
  const wrap = Boolean((document.getElementById('settingsDiffWordWrap') as HTMLInputElement | null)?.checked);
  const defMode = (document.getElementById('settingsDiffDefaultMode') as HTMLSelectElement | null)?.value || 'split';
  const root = document.documentElement;
  root.style.setProperty('--ui-scale', scale);
  root.style.setProperty('--diff-font-size', `${diffFont}px`);
  root.style.setProperty('--diff-tab-size', tabSize);
  root.classList.toggle('reduced-motion', reduced);
  root.classList.toggle('diff-wrap', wrap);
  root.classList.toggle('compact-density', density === 'compact');

  const dv = document.getElementById('diffViewMode') as HTMLSelectElement | null;
  if (dv && (defMode === 'split' || defMode === 'unified')) {
    dv.value = defMode;
  }
  const g = globalThis as unknown as { codepulseDesktop?: { setZoomFactor?: (f: number) => Promise<void> } };
  if (g.codepulseDesktop?.setZoomFactor) {
    const parsedScale = Number(scale);
    if (Number.isFinite(parsedScale) && parsedScale >= 0.75 && parsedScale <= 1.5) {
      void g.codepulseDesktop.setZoomFactor(parsedScale);
    }
  }
  syncViewMenuState();
  if (reduced || localStorage.getItem('codepulse_particles_enabled') === '1') {
    void toggleAmbientParticlesUi(!reduced && localStorage.getItem('codepulse_particles_enabled') === '1', state.theme);
  }
}

export function togglePollinationsNoticeUi(provider: string): void {
  const box = document.getElementById('pollinationsPrivacyBox');
  if (!box) return;
  box.classList.toggle('hidden', provider !== 'pollinations-free');
  if (provider === 'pollinations-free') {
    const fw = document.getElementById('settingsPrivacyFirewall') as HTMLInputElement | null;
    if (fw) fw.checked = true;
  }
}

export function renderAiProfileSelectors(): void {
  const optsHtml =
    '<option value="">Default Global Configuration</option>' +
    state.aiProfiles
      .map(
        (p) =>
          `<option value="${escapeHtml(p.id)}" ${p.id === state.activeProfileId ? 'selected' : ''}>${escapeHtml(p.name)} (${escapeHtml(p.provider)}/${escapeHtml(p.model)})</option>`
      )
      .join('');
  ['aiProfileSelect', 'drawerProfileSelect', 'launcherAiSelect'].forEach((id) => {
    const el = document.getElementById(id) as HTMLSelectElement | null;
    if (el) {
      el.innerHTML =
        id === 'launcherAiSelect'
          ? '<option value="">Active Vault (Default)</option>' +
            state.aiProfiles
              .map(
                (p) =>
                  `<option value="${escapeHtml(p.id)}" ${p.id === state.activeProfileId ? 'selected' : ''}>${escapeHtml(p.name)} (${escapeHtml(p.provider)}/${escapeHtml(p.model)})</option>`
              )
              .join('')
          : optsHtml;
      el.value = state.activeProfileId || '';
    }
  });
  const delBtn = document.getElementById('deleteAiProfileBtn') as HTMLButtonElement | null;
  if (delBtn) {
    const selVal = (document.getElementById('aiProfileSelect') as HTMLSelectElement | null)?.value || state.activeProfileId || '';
    delBtn.disabled = !selVal;
  }
  const listWrap = document.getElementById('savedAiProfilesList');
  if (listWrap) {
    if (state.aiProfiles.length === 0) {
      listWrap.innerHTML = '<div class="muted" style="font-size:12px">No saved named profiles yet. Save one below to switch or delete anytime.</div>';
    } else {
      listWrap.innerHTML = state.aiProfiles
        .map((p) => {
          const isActive = p.id === state.activeProfileId;
          return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 10px;border:1px solid var(--border-subtle,rgba(148,163,184,0.22));border-radius:8px;font-size:12px">
            <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
              <strong>${escapeHtml(p.name)}</strong>
              <span class="muted"> · ${escapeHtml(p.provider)}/${escapeHtml(p.model)}</span>
              ${isActive ? ' <span class="pill pill-sm pill-ok">ACTIVE</span>' : ''}
            </div>
            <div style="display:flex;gap:6px;flex-shrink:0">
              ${isActive ? '' : `<button type="button" class="btn btn-xs btn-secondary" onclick="activateAiProfileUi('${escapeHtml(p.id)}', this)">Activate</button>`}
              <button type="button" class="btn btn-xs btn-ghost" style="color:var(--red,#ef4444);border:1px solid rgba(239,68,68,0.35)" onclick="deleteAiProfileUi(this, '${escapeHtml(p.id)}')">Delete</button>
            </div>
          </div>`;
        })
        .join('');
    }
  }
  const verifierSel = document.getElementById('launcherVerifierSelect') as HTMLSelectElement | null;
  if (verifierSel) {
    const prevVer = verifierSel.value;
    verifierSel.innerHTML =
      '<option value="">Same as Primary / Routing</option>' +
      state.aiProfiles
        .map(
          (p) =>
            `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.provider)}/${escapeHtml(p.model)})</option>`
        )
        .join('');
    if (prevVer) verifierSel.value = prevVer;
  }
  const cmpWrap = document.getElementById('compareModelsCheckboxes');
  if (cmpWrap) {
    if (state.aiProfiles.length === 0) {
      cmpWrap.innerHTML = '<span class="muted">Save 2+ AI profiles in Settings → AI Providers to compare models in parallel.</span>';
    } else {
      cmpWrap.innerHTML = state.aiProfiles
        .map(
          (p) =>
            `<label class="toggle-pill" data-sort-key="${escapeHtml(p.id)}"><input type="checkbox" class="compare-profile-chk" value="${escapeHtml(p.id)}" ${p.id === state.activeProfileId ? 'checked' : ''} /> <span>${escapeHtml(p.name)} <span class="muted mono">(${escapeHtml(p.model)})</span></span></label>`
        )
        .join('');
      initSortableFallbackList('compareModelsCheckboxes');
    }
  }
  const routeOptsHtml =
    '<option value="">Use Active Profile</option>' +
    state.aiProfiles
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.provider)})</option>`)
      .join('');
  document.querySelectorAll<HTMLSelectElement>('.stage-routing-select').forEach((sel) => {
    const prev = sel.value;
    sel.innerHTML = routeOptsHtml;
    if (prev) sel.value = prev;
  });
}

export function onSelectAiProfileInSettings(profileId: string): void {
  const delBtn = document.getElementById('deleteAiProfileBtn') as HTMLButtonElement | null;
  if (delBtn) delBtn.disabled = !profileId;
  const p = state.aiProfiles.find((x) => x.id === profileId);
  if (!p) return;
  const setVal = (id: string, v: string | number) => {
    const el = document.getElementById(id) as HTMLInputElement | HTMLSelectElement | null;
    if (el) el.value = String(v);
  };
  setVal('dialProfileName', p.name);
  const provEl = document.getElementById('dialProvider') as HTMLSelectElement | null;
  if (provEl) {
    provEl.dataset.desiredProvider = p.provider;
    const validIds = new Set(Array.from(provEl.options).map((o) => o.value));
    provEl.value = resolveUiProviderAlias(p.provider, validIds) || p.provider;
  }
  populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', p.model);
  setVal('dialFastModel', p.fastModel || '');
  setVal('dialBaseUrl', p.baseUrl || '');
  setVal('dialTemperature', p.temperature ?? 0.15);
  setVal('dialMaxOutputTokens', p.maxOutputTokens ?? 8192);
  setVal('settingsAiTimeoutSec', p.timeoutSec ?? 90);
  togglePollinationsNoticeUi(p.provider);
  void fetchLiveModelsForProviderUi(p.provider, { baseUrl: p.baseUrl || undefined, silent: true });
}

const PANE_LABELS: Record<string, string> = {
  general: 'General',
  ai: 'AI Models',
  scans: 'Scan & Rules',
  github: 'Git & Integrations',
  notifications: 'Notifications',
  updates: 'Updates',
  advanced: 'Data & Advanced',
  shortcuts: 'Keyboard Shortcuts',
  credits: 'About & Legal'
};

export function filterSettingsUi(rawQuery: string): void {
  const q = rawQuery.trim().toLowerCase();
  const clearBtn = document.getElementById('settingsSearchClearBtn');
  const summaryEl = document.getElementById('settingsSearchSummary');
  if (clearBtn) clearBtn.classList.toggle('hidden', !q);

  const sections = document.querySelectorAll<HTMLElement>('.settings-pane .setting-section');
  const paneHits = new Map<string, number>();
  let totalHits = 0;

  sections.forEach((sec) => {
    const text = (sec.textContent || '').toLowerCase();
    const hit = !q || text.includes(q);
    sec.classList.toggle('search-hidden', !hit);
    sec.classList.toggle('search-hit', Boolean(q && hit));
    const pane = sec.closest<HTMLElement>('.settings-pane');
    if (q && hit && pane?.id.startsWith('spane-')) {
      const pid = pane.id.slice(6);
      paneHits.set(pid, (paneHits.get(pid) ?? 0) + 1);
      totalHits++;
    }
  });

  document.querySelectorAll<HTMLElement>('#settingsNav .settings-nav-btn').forEach((btn) => {
    const pid = btn.dataset.spane || '';
    const count = paneHits.get(pid) ?? 0;
    let badge = btn.querySelector<HTMLElement>('.settings-nav-hit-badge');
    if (q && count > 0) {
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'settings-nav-hit-badge';
        btn.appendChild(badge);
      }
      badge.textContent = String(count);
    } else if (badge) {
      badge.remove();
    }
  });

  if (summaryEl) {
    if (!q) {
      summaryEl.classList.add('hidden');
      summaryEl.innerHTML = '';
    } else {
      summaryEl.classList.remove('hidden');
      if (totalHits === 0) {
        summaryEl.innerHTML = `<span>No matching settings found for "<strong>${escapeHtml(rawQuery)}</strong>" across any pane.</span> <button type="button" class="btn btn-xs btn-ghost" onclick="resetSettingsSearchUi()">Reset Search</button>`;
      } else {
        const chips = Array.from(paneHits.entries())
          .map(
            ([pid, cnt]) =>
              `<button type="button" class="btn btn-xs btn-secondary" onclick="showSettingsPane('${escapeHtml(pid)}')">${escapeHtml(PANE_LABELS[pid] || pid)} (${cnt})</button>`
          )
          .join('');
        summaryEl.innerHTML = `<span class="muted">${totalHits} section(s) matched:</span> <div class="row-gap">${chips}</div>`;
      }
    }
  }

  if (q) {
    const firstMatchPane = Array.from(paneHits.keys())[0];
    if (firstMatchPane) {
      (window as unknown as { showSettingsPane?: (p: string) => void }).showSettingsPane?.(firstMatchPane);
    }
  }
}

export function resetSettingsSearchUi(): void {
  const inp = document.getElementById('settingsSearchInput') as HTMLInputElement | null;
  if (inp) {
    inp.value = '';
    inp.focus();
  }
  filterSettingsUi('');
}

export async function loadStorageHealthUi(): Promise<void> {
  const box = document.getElementById('storageHealthBox');
  if (!box) return;
  const res = await api<{
    storage?: {
      dbSizeMb?: number;
      dbSizeBytes?: number;
      jobsCount?: number;
      findingsCount?: number;
      reposCount?: number;
      cacheEntriesCount?: number;
    };
    tempClonesCount?: number;
    tempClonesMb?: number;
  } | null>('/api/storage/health').catch(() => null);
  if (!res || !res.storage) {
    box.textContent = 'Storage health telemetry unavailable.';
    return;
  }
  const s = res.storage;
  box.textContent = `SQLite: ${s.dbSizeMb ?? 0} MB · Temp clones: ${res.tempClonesCount ?? 0} (${res.tempClonesMb ?? 0} MB) · repos:${s.reposCount ?? 0} · jobs:${s.jobsCount ?? 0} · findings:${s.findingsCount ?? 0} · cache:${s.cacheEntriesCount ?? 0}`;
}

export async function vacuumStorageUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ error?: string }>('/api/storage/vacuum', { method: 'POST', body: '{}' });
    await loadStorageHealthUi();
    if (!res || res.error) {
      showToast('err', res?.error || 'SQLite vacuum failed.');
      return;
    }
    showToast('ok', 'SQLite WAL checkpoint & VACUUM completed.');
  });
}

export async function pruneStorageUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const cleanTemp = Boolean((document.getElementById('settingsAutoCleanTemp') as HTMLInputElement | null)?.checked);
    const res = await api<{ removedJobs?: number; removedTempDirs?: number; error?: string }>('/api/storage/prune', {
      method: 'POST',
      body: JSON.stringify({ keepLast: 50, cleanTemp })
    });
    await loadStorageHealthUi();
    if (!res || res.error) {
      showToast('err', res?.error || 'Failed to prune old scan jobs.');
      return;
    }
    showToast('ok', `Pruned ${res.removedJobs ?? 0} old job(s) & ${res.removedTempDirs ?? 0} temp clone(s).`);
  });
}

function resolveUiProviderAlias(raw: string, validIds: Set<string>): string {
  const key = String(raw || '').trim();
  if (!key) return '';
  if (validIds.has(key)) return key;
  const map: Record<string, string> = {
    openrouter: 'open_router',
    open_router: 'openrouter',
    'github-models': 'github_models',
    github_models: 'github-models',
    'openai-compatible': 'openai_custom',
    openai_custom: 'openai-compatible',
    'anthropic-compatible': 'anthropic_custom',
    anthropic_custom: 'anthropic-compatible',
    openai_api: 'openai'
  };
  const alt = map[key];
  return alt && validIds.has(alt) ? alt : '';
}

export function populateModelDropdown(providerId: string, selectId: string, customId?: string, currentVal?: string): void {
  const providerEl = document.getElementById(providerId) as HTMLSelectElement | null;
  const sel = document.getElementById(selectId) as HTMLSelectElement | null;
  if (!providerEl || !sel) return;
  const pVal = providerEl.value;
  const aliasKey =
    pVal === 'open_router'
      ? 'openrouter'
      : pVal === 'github_models'
        ? 'github-models'
        : pVal === 'openai_custom'
          ? 'openai-compatible'
          : pVal === 'openai_api'
            ? 'openai'
            : '';
  const rawModels = state.modelCatalog[pVal] || (aliasKey ? state.modelCatalog[aliasKey] : undefined) || [];
  const models = [...rawModels].sort(alphaCompare);
  const effectiveCurrent = currentVal ?? (sel.value && sel.value !== '__custom__' ? sel.value : '');
  sel.innerHTML =
    (models.length > 0
      ? models.map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`).join('')
      : '<option value="__custom__">Enter custom model id...</option>') +
    (models.length > 0 ? '<option value="__custom__">Custom model...</option>' : '');
  const customEl = customId ? (document.getElementById(customId) as HTMLInputElement | null) : null;
  if (effectiveCurrent && models.includes(effectiveCurrent)) {
    sel.value = effectiveCurrent;
    if (customEl) customEl.classList.add('hidden');
  } else if (effectiveCurrent) {
    sel.value = '__custom__';
    if (customEl) {
      customEl.value = effectiveCurrent;
      customEl.classList.remove('hidden');
    }
  } else if (models.length === 0 && customEl) {
    sel.value = '__custom__';
    customEl.classList.remove('hidden');
  }
}

export function toggleCustomModel(selectId: string, customId: string): void {
  const sel = document.getElementById(selectId) as HTMLSelectElement | null;
  const c = document.getElementById(customId);
  if (c && sel) c.classList.toggle('hidden', sel.value !== '__custom__');
}

export function getSelectedModelValue(selectId: string, customId: string): string {
  const sel = (document.getElementById(selectId) as HTMLSelectElement | null)?.value || '';
  return sel === '__custom__' ? ((document.getElementById(customId) as HTMLInputElement | null)?.value.trim() || '') : sel;
}

interface UiCatalogProvider {
  id: string;
  name: string;
  hasFreeTier?: boolean;
  isLocal?: boolean;
  defaultModels?: string[];
}

interface UiCatalogModel {
  id: string;
  fullId: string;
  displayName: string;
  providerId: string;
  providerName: string;
  isFree: boolean;
  freeTierKind: 'zero_cost' | 'free_tier' | 'local' | 'paid';
  contextWindow?: number;
  supportsVision?: boolean;
  supportsReasoning?: boolean;
}

let cachedUniversalCatalog: {
  providers: UiCatalogProvider[];
  freeModels: UiCatalogModel[];
  paidModels: UiCatalogModel[];
} = { providers: [], freeModels: [], paidModels: [] };

const alphaCompare = (a: string, b: string) =>
  a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });

export function populateProviderSelectsFromCatalog(providers: UiCatalogProvider[]): void {
  if (!providers || providers.length === 0) return;
  const sorted = [...providers].sort((a, b) => alphaCompare(a.name, b.name));
  const validIds = new Set(sorted.map((p) => p.id));
  for (const selId of ['dialProvider', 'quickAiProvider', 'wizProvider']) {
    const sel = document.getElementById(selId) as HTMLSelectElement | null;
    if (!sel) continue;
    const prev = sel.dataset.desiredProvider || sel.value;
    sel.innerHTML = sorted
      .map((p) => {
        const suffix = p.isLocal ? ' · Local' : p.hasFreeTier ? ' · Free Tier' : '';
        return `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}${suffix}</option>`;
      })
      .join('');
    const matched = resolveUiProviderAlias(prev, validIds);
    if (matched) sel.value = matched;
    else if (validIds.has('pollinations-free')) sel.value = 'pollinations-free';
  }
}

function modelRowHtml(m: UiCatalogModel): string {
  const badge =
    m.freeTierKind === 'local'
      ? '<span class="pill pill-sm">LOCAL</span>'
      : m.freeTierKind === 'zero_cost'
        ? '<span class="pill pill-sm pill-ok">FREE</span>'
        : m.freeTierKind === 'free_tier'
          ? '<span class="pill pill-sm pill-accent">FREE TIER</span>'
          : '';
  const ctx = m.contextWindow ? `<span class="muted" style="font-size:10px">${Math.round(m.contextWindow / 1000)}k</span>` : '';
  return `<button type="button" class="btn btn-xs btn-ghost" style="width:100%;justify-content:space-between;text-align:left;padding:5px 8px;border-bottom:1px solid var(--border-subtle,rgba(148,163,184,0.16))" onclick="selectCatalogModelUi('${escapeHtml(m.providerId)}','${escapeHtml(m.id)}')">
    <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><strong>${escapeHtml(m.displayName)}</strong> <span class="muted" style="font-size:11px">· ${escapeHtml(m.providerName)}</span></span>
    <span style="display:flex;gap:4px;align-items:center;flex-shrink:0">${ctx}${badge}</span>
  </button>`;
}

export function renderModelBrowserUi(): void {
  const searchEl = document.getElementById('modelBrowserSearch') as HTMLInputElement | null;
  const freeOnlyEl = document.getElementById('modelBrowserFreeOnly') as HTMLInputElement | null;
  const countsEl = document.getElementById('modelBrowserCounts');
  const freeBox = document.getElementById('modelBrowserFreeSection');
  const paidBox = document.getElementById('modelBrowserPaidSection');
  if (!freeBox || !paidBox || !countsEl) return;

  const q = (searchEl?.value || '').trim().toLowerCase();
  const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
  const freeOnly = Boolean(freeOnlyEl?.checked);

  const matchModel = (m: UiCatalogModel) => {
    if (tokens.length === 0) return true;
    const hay = `${m.id} ${m.fullId} ${m.displayName} ${m.providerId} ${m.providerName} ${m.isFree ? 'free' : 'paid'} ${m.freeTierKind === 'local' ? 'local' : ''} ${m.supportsVision ? 'vision' : ''} ${m.supportsReasoning ? 'reasoning' : ''} code`.toLowerCase();
    return tokens.every((t) => {
      if (t === 'free') return m.isFree;
      if (t === 'local') return m.freeTierKind === 'local';
      if (t === 'vision') return Boolean(m.supportsVision);
      if (t === 'reasoning') return Boolean(m.supportsReasoning);
      return hay.includes(t);
    });
  };

  const freeList = cachedUniversalCatalog.freeModels.filter(matchModel).sort((a, b) => alphaCompare(a.displayName, b.displayName));
  const paidList = freeOnly
    ? []
    : cachedUniversalCatalog.paidModels.filter(matchModel).sort((a, b) => alphaCompare(a.displayName, b.displayName));

  countsEl.textContent = `${cachedUniversalCatalog.providers.length} providers · Free Models (${freeList.length}) · Paid / Standard Models (${paidList.length}) · Sorted A → Z`;

  freeBox.innerHTML =
    `<div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:4px">Free Models (${freeList.length})</div>` +
    `<div style="max-height:190px;overflow:auto;border:1px solid var(--border-subtle,rgba(148,163,184,0.22));border-radius:8px">` +
    (freeList.length > 0 ? freeList.slice(0, 120).map(modelRowHtml).join('') : '<div class="muted" style="padding:8px;font-size:12px">No matching free models.</div>') +
    `</div>`;

  if (freeOnly) {
    paidBox.innerHTML = '';
  } else {
    paidBox.innerHTML =
      `<div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:4px">Paid / Standard Models (${paidList.length})</div>` +
      `<div style="max-height:190px;overflow:auto;border:1px solid var(--border-subtle,rgba(148,163,184,0.22));border-radius:8px">` +
      (paidList.length > 0 ? paidList.slice(0, 120).map(modelRowHtml).join('') : '<div class="muted" style="padding:8px;font-size:12px">No matching paid/standard models.</div>') +
      `</div>`;
  }
}

export function clearModelBrowserSearchUi(): void {
  const searchEl = document.getElementById('modelBrowserSearch') as HTMLInputElement | null;
  if (searchEl) searchEl.value = '';
  renderModelBrowserUi();
}

export function selectCatalogModelUi(providerId: string, modelId: string): void {
  const pEl = document.getElementById('dialProvider') as HTMLSelectElement | null;
  if (pEl) {
    pEl.dataset.desiredProvider = providerId;
    pEl.value = providerId;
  }
  populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', modelId);
  showToast('ok', `Selected ${providerId}/${modelId}`);
}

let liveModelsKeyTimer: ReturnType<typeof setTimeout> | null = null;
let lastLiveModelsReqId = 0;

export function scheduleFetchLiveModelsFromKeyInput(): void {
  if (liveModelsKeyTimer) clearTimeout(liveModelsKeyTimer);
  const key = (document.getElementById('dialApiKey') as HTMLInputElement | null)?.value.trim() || '';
  if (key.length < 8) return;
  liveModelsKeyTimer = setTimeout(() => {
    void fetchLiveModelsForProviderUi(undefined, { silent: true });
  }, 550);
}

export async function fetchLiveModelsForProviderUi(
  providerOverride?: string,
  opts: { silent?: boolean; apiKey?: string; baseUrl?: string; btnEl?: HTMLElement | null } = {}
): Promise<void> {
  const provEl = document.getElementById('dialProvider') as HTMLSelectElement | null;
  const statusEl = document.getElementById('dialModelsStatus');
  const provider = (providerOverride || provEl?.value || '').trim();
  if (!provider) return;
  const apiKey = opts.apiKey ?? ((document.getElementById('dialApiKey') as HTMLInputElement | null)?.value.trim() || undefined);
  const baseUrl = opts.baseUrl ?? ((document.getElementById('dialBaseUrl') as HTMLInputElement | null)?.value.trim() || undefined);
  const reqId = ++lastLiveModelsReqId;

  const exec = async () => {
    if (statusEl) {
      statusEl.textContent = `Fetching live models from ${provider}...`;
      statusEl.style.color = 'var(--muted, #94a3b8)';
    }
    const res = await api<{
      ok?: boolean;
      provider?: string;
      source?: 'live' | 'fallback';
      models?: string[];
      freeModels?: UiCatalogModel[];
      paidModels?: UiCatalogModel[];
      error?: string;
    }>('/api/ai/providers/models', {
      method: 'POST',
      body: JSON.stringify({ provider, apiKey, baseUrl })
    }).catch((err: Error) => ({
      ok: false,
      provider,
      source: 'fallback' as const,
      models: [] as string[],
      freeModels: [] as UiCatalogModel[],
      paidModels: [] as UiCatalogModel[],
      error: err.message
    }));

    if (reqId !== lastLiveModelsReqId) return;
    const canonical = res.provider || provider;
    const models = Array.isArray(res.models) ? res.models : [];
    if (models.length > 0) {
      const sorted = [...new Set(models)].sort(alphaCompare);
      state.modelCatalog[provider] = sorted;
      state.modelCatalog[canonical] = sorted;
      if (canonical === 'open_router') state.modelCatalog.openrouter = sorted;
      if (canonical === 'github_models') state.modelCatalog['github-models'] = sorted;
      if (canonical === 'openai_custom') state.modelCatalog['openai-compatible'] = sorted;
      const curModel = getSelectedModelValue('dialModel', 'dialCustomModel');
      populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', curModel || sorted[0]);
      if (res.source === 'live') {
        const otherFree = cachedUniversalCatalog.freeModels.filter((m) => m.providerId !== canonical);
        const otherPaid = cachedUniversalCatalog.paidModels.filter((m) => m.providerId !== canonical);
        cachedUniversalCatalog.freeModels = [...otherFree, ...(res.freeModels || [])];
        cachedUniversalCatalog.paidModels = [...otherPaid, ...(res.paidModels || [])];
        renderModelBrowserUi();
      }
    }
    if (statusEl) {
      if (res.source === 'live') {
        statusEl.textContent = `✓ ${models.length} live model(s) loaded directly from ${provider}.`;
        statusEl.style.color = 'var(--green, #22c55e)';
      } else {
        statusEl.textContent = `Fallback list (${models.length}) — ${res.error || 'add API key to pull live models.'}`;
        statusEl.style.color = 'var(--amber, #f59e0b)';
      }
    }
    if (!opts.silent) {
      if (res.source === 'live') showToast('ok', `Loaded ${models.length} live model(s) from ${provider}.`);
      else showToast('warn', res.error || `Using fallback list for ${provider}.`);
    }
  };

  if (opts.btnEl) await withButtonLoading(opts.btnEl, exec);
  else await exec();
}

export async function refreshUniversalModelCatalogUi(btnEl?: HTMLElement | null, refresh = true): Promise<void> {
  const run = async () => {
    const res = await api<{
      providers?: UiCatalogProvider[];
      freeModels?: UiCatalogModel[];
      paidModels?: UiCatalogModel[];
      liveProviders?: string[];
      fallbackProviders?: string[];
    }>(`/api/ai/catalog${refresh ? '?refresh=1' : ''}`);
    if (!res || !Array.isArray(res.providers)) return;
    cachedUniversalCatalog = {
      providers: res.providers,
      freeModels: res.freeModels || [],
      paidModels: res.paidModels || []
    };
    const grouped: Record<string, string[]> = {};
    for (const m of [...cachedUniversalCatalog.freeModels, ...cachedUniversalCatalog.paidModels]) {
      if (!grouped[m.providerId]) grouped[m.providerId] = [];
      if (!grouped[m.providerId]!.includes(m.id)) grouped[m.providerId]!.push(m.id);
    }
    for (const p of cachedUniversalCatalog.providers) {
      if (grouped[p.id]) {
        const sorted = grouped[p.id]!.sort(alphaCompare);
        state.modelCatalog[p.id] = sorted;
        if (p.id === 'open_router') state.modelCatalog.openrouter = sorted;
        if (p.id === 'github_models') state.modelCatalog['github-models'] = sorted;
        if (p.id === 'openai_custom') state.modelCatalog['openai-compatible'] = sorted;
      } else if (p.defaultModels?.length) {
        state.modelCatalog[p.id] = [...p.defaultModels].sort(alphaCompare);
      }
    }
    populateProviderSelectsFromCatalog(cachedUniversalCatalog.providers);
    populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel');
    populateModelDropdown('wizProvider', 'wizModel', 'wizCustomModel');
    renderModelBrowserUi();
    if (btnEl && Array.isArray(res.liveProviders)) {
      const statusEl = document.getElementById('dialModelsStatus');
      if (statusEl) {
        statusEl.textContent = `${res.liveProviders.length} provider(s) live-discovered · ${res.freeModels?.length ?? 0} free model(s)`;
        statusEl.style.color = res.liveProviders.length > 0 ? 'var(--green, #22c55e)' : 'var(--muted, #94a3b8)';
      }
    }
  };
  if (btnEl) {
    await withButtonLoading(btnEl, async () => {
      await run();
      showToast('ok', `Refreshed ${cachedUniversalCatalog.providers.length} providers & ${cachedUniversalCatalog.freeModels.length} free models.`);
    });
  } else {
    await run();
  }
}

export async function clearCacheStorageUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ clearedCacheRows?: number; removedTempDirs?: number; error?: string }>('/api/storage/clear-cache', {
      method: 'POST',
      body: '{}'
    });
    await loadStorageHealthUi();
    if (!res || res.error) {
      showToast('err', res?.error || 'Failed to clear cache.');
      return;
    }
    showToast('ok', `Cleared ${res.clearedCacheRows ?? 0} cache entry(s) & ${res.removedTempDirs ?? 0} temp git clone(s).`);
  });
}

export async function purgeScanHistoryUi(btnEl?: HTMLElement | null): Promise<void> {
  const confirmed = await safeConfirmDialog(
    'Purge all completed, failed, and cancelled scan history while keeping repos and credentials?',
    { title: 'Purge Scan History', confirmText: 'Purge History', danger: true }
  );
  if (!confirmed) return;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ removedJobs?: number; error?: string }>('/api/storage/purge-history', {
      method: 'POST',
      body: JSON.stringify({ confirmPurge: true })
    });
    await loadStorageHealthUi();
    if (!res || res.error) {
      showToast('err', res?.error || 'Failed to purge scan history.');
      return;
    }
    const win = window as unknown as { refreshAll?: () => Promise<void> };
    if (win.refreshAll) await win.refreshAll();
    showToast('ok', `Purged ${res.removedJobs ?? 0} archived scan(s) & compacted SQLite.`);
  });
}

export async function factoryResetAppUi(btnEl?: HTMLElement | null): Promise<void> {
  const confirmed = await safeConfirmDialog(
    'Factory Reset: clear ALL local repos, scan history, settings & caches? (.env secrets are untouched unless deleted manually)',
    { title: 'Factory Reset', confirmText: 'Continue', danger: true }
  );
  if (!confirmed) {
    return;
  }
  const token = await safePromptDialog('Type RESET to confirm clearing all CodePulse app data:', '', {
    title: 'Confirm Factory Reset',
    confirmText: 'Reset App Data',
    placeholder: 'RESET'
  });
  if (token?.trim().toUpperCase() !== 'RESET') {
    showToast('info', 'Factory reset cancelled.');
    return;
  }
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ error?: string }>('/api/storage/factory-reset', {
      method: 'POST',
      body: JSON.stringify({ confirmReset: 'RESET_ALL_DATA' })
    });
    if (!res || res.error) {
      showToast('err', res?.error || 'Factory reset failed.');
      return;
    }
    try {
      localStorage.clear();
    } catch {
      // ignore storage clear error
    }
    showToast('ok', 'All CodePulse workspace data reset. Reloading...');
    window.location.reload();
  });
}

export async function saveGeneralPreferences(btnEl: HTMLElement | null, refreshAllFn: () => Promise<void>): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const body = buildSettingsPayload();
    const res = await api('/api/settings', { method: 'PUT', body: JSON.stringify(body) });
    if (res.error) return showToast('err', res.error);
    applyAppearancePrefs();
    clearSettingsDirty();
    await Promise.all([refreshAllFn(), loadTelemetryPreview()]);
    showToast('ok', 'Preferences saved cleanly.');
  });
}

export async function loadTelemetryPreview(btnEl?: HTMLElement | null): Promise<void> {
  const run = async () => {
    const res = await api('/api/telemetry/preview').catch(() => ({}));
    const statsEl = document.getElementById('telemetryLocalStats');
    const preEl = document.getElementById('telemetryPayloadPreview');
    const wizPre = document.getElementById('wizTelemetryPreviewBox');
    if (statsEl && res.stats) {
      statsEl.textContent = `Opt-In: ${res.stats.optIn ? 'ENABLED' : 'DISABLED (Default)'} · Scans: ${res.stats.totalScans} · Findings: ${res.stats.totalFindings}`;
    }
    if (preEl && res.samplePayload) {
      preEl.textContent = JSON.stringify(res.samplePayload, null, 2);
    }
    if (wizPre && res.samplePayload) {
      wizPre.textContent = JSON.stringify(res.samplePayload, null, 2);
    }
  };
  if (btnEl) await withButtonLoading(btnEl, run);
  else await run();
}

export async function testTelemetryConnectionUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const out = document.getElementById('telemetryHealthResult');
    const res = await api<{ ok: boolean; endpoint: string; status: number; latencyMs: number; service?: string; error?: string }>(
      '/api/telemetry/health-check'
    ).catch((err: Error) => ({ ok: false, endpoint: '', status: 0, latencyMs: 0, service: undefined as string | undefined, error: err.message }));
    if (out) {
      out.innerHTML = res.ok
        ? `<span style="color:var(--green)">✓ Connected (${res.status} OK · ${res.latencyMs}ms · ${escapeHtml(res.service || 'codepulse-telemetry')})</span>`
        : `<span style="color:var(--red)">✗ Unreachable (${escapeHtml(res.error || `HTTP ${res.status}`)})</span>`;
    }
    showToast(res.ok ? 'ok' : 'err', res.ok ? `Telemetry endpoint healthy (${res.latencyMs}ms).` : 'Telemetry endpoint unreachable.');
  });
}

const LEGAL_META: Record<string, { title: string; url: string }> = {
  privacyMd: { title: 'Privacy Policy', url: 'https://github.com/codepulse-oss/CodePulse/blob/main/PRIVACY.md' },
  termsMd: { title: 'Terms of Use', url: 'https://github.com/codepulse-oss/CodePulse/blob/main/TERMS.md' },
  licenseTxt: { title: 'Open-Source License (AGPL-3.0 / MIT)', url: 'https://github.com/codepulse-oss/CodePulse/blob/main/LICENSE' },
  changelogMd: { title: 'Release Changelog', url: 'https://github.com/codepulse-oss/CodePulse/releases' }
};

function formatInlineLegalMd(raw: string): string {
  return escapeHtml(raw)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
}

function renderFormattedMarkdownHtml(md: string): string {
  const lines = String(md || '').split(/\r?\n/);
  const out: string[] = [];
  let inList = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (inList) { out.push('</ul>'); inList = false; }
      continue;
    }
    if (/^---+$/.test(trimmed)) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push('<hr />');
      continue;
    }
    const hMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      if (inList) { out.push('</ul>'); inList = false; }
      const lvl = hMatch[1]!.length;
      out.push(`<h${lvl}>${formatInlineLegalMd(hMatch[2]!)}</h${lvl}>`);
      continue;
    }
    const liMatch = /^(?:[-*]|\d+\.)\s+(.+)$/.exec(trimmed);
    if (liMatch) {
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${formatInlineLegalMd(liMatch[1]!)}</li>`);
      continue;
    }
    if (inList) { out.push('</ul>'); inList = false; }
    out.push(`<p>${formatInlineLegalMd(trimmed)}</p>`);
  }
  if (inList) out.push('</ul>');
  return out.join('\n');
}

export async function loadLegalDoc(docKey: string): Promise<void> {
  if (!state.legalCache) {
    state.legalCache = await api('/api/legal/docs').catch(() => ({}));
  }
  const meta = LEGAL_META[docKey] || LEGAL_META.privacyMd!;
  const titleEl = document.getElementById('legalReaderTitle');
  if (titleEl) titleEl.textContent = meta.title;
  const ghLink = document.getElementById('legalReaderGithubLink') as HTMLAnchorElement | null;
  if (ghLink) ghLink.href = meta.url;
  document.querySelectorAll<HTMLElement>('.legal-tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.legalKey === docKey);
  });
  const bodyEl = document.getElementById('legalReaderBody');
  const raw = state.legalCache?.[docKey] || 'Document unavailable.';
  if (bodyEl) {
    bodyEl.innerHTML =
      docKey === 'licenseTxt'
        ? `<div class="legal-license-prose">${escapeHtml(raw).replace(/\n{2,}/g, '</p><p>').replace(/\n/g, '<br />')}</div>`
        : `<div class="legal-md-prose">${renderFormattedMarkdownHtml(raw)}</div>`;
  }
}

export async function openLegalReaderModal(docKey = 'privacyMd'): Promise<void> {
  const modal = document.getElementById('legalReaderModal') as HTMLDialogElement | null;
  await loadLegalDoc(docKey);
  safeShowModal(modal, { allowStacked: true });
}

export function stopDevicePolling(): void {
  state.devicePollActive = false;
  if (state.devicePollTimer) {
    clearTimeout(state.devicePollTimer);
    state.devicePollTimer = null;
  }
}

export async function pollDeviceOnce(containerId: string, onSuccess: () => Promise<void>): Promise<boolean> {
  if (!state.deviceSession?.sessionId) return true;
  const statusEl = document.getElementById(`${containerId}-status`);
  if (statusEl) statusEl.textContent = 'Checking authorization with GitHub...';

  const p = await api('/api/github/device/poll', {
    method: 'POST',
    body: JSON.stringify({ sessionId: state.deviceSession.sessionId })
  }).catch((err: Error) => ({ status: 'error', error: err.message }));

  if (p.status === 'authorized') {
    stopDevicePolling();
    if (statusEl) statusEl.innerHTML = `<span style="color:var(--green)">Authorized ✓ (${escapeHtml(p.maskedGithubToken || '')})</span>`;
    showToast('ok', 'GitHub authorized! Loading your repositories...');
    await onSuccess();
    return true;
  }

  if (p.status === 'expired' || p.status === 'denied' || p.status === 'error') {
    stopDevicePolling();
    if (statusEl) statusEl.innerHTML = `<span style="color:var(--red)">${escapeHtml(p.error || p.status)}</span>`;
    showToast('err', p.error || `GitHub authorization ${p.status}`);
    return true;
  }

  if (p.status === 'slow_down' && p.interval) {
    state.deviceSession.interval = p.interval;
  }
  if (statusEl) {
    statusEl.textContent = `Waiting for GitHub approval (checking every ${Math.max((state.deviceSession.interval || 5) + 1, 6)}s)...`;
  }
  return false;
}

export async function launchWebGpuLocalModelUi(modelId?: string, airGapMode = false): Promise<void> {
  if (airGapMode) {
    showToast('err', 'Air-Gap Mode is active: in-browser WebGPU model download is blocked.');
    return;
  }
  const nav = navigator as Navigator & { gpu?: unknown };
  if (!nav.gpu) {
    showToast('warn', 'WebGPU is not available in this browser viewport.');
    return;
  }
  const targetModel = modelId || 'Qwen2.5-Coder-1.5B-Instruct-q4f16_1-MLC';
  const workerWin = globalThis as unknown as { __cpWebLlmWorker?: Worker };
  if (!workerWin.__cpWebLlmWorker) {
    workerWin.__cpWebLlmWorker = new Worker('/dist/webllm-worker.bundle.js');
  }
  const w = workerWin.__cpWebLlmWorker;
  w.onmessage = (ev: MessageEvent<{ type: string; progress?: number; text?: string; error?: string; modelId?: string }>) => {
    const msg = ev.data;
    if (!msg) return;
    const box = document.getElementById('localModelsDetectBox');
    if (msg.type === 'progress' && box) {
      box.innerHTML = `<span class="pill pill-accent">WebGPU Loading (${msg.progress ?? 0}%): ${escapeHtml(msg.text || '')}</span>`;
    } else if (msg.type === 'ready') {
      if (box) box.innerHTML = `<span class="pill pill-ok">WebGPU Ready ✓ · ${escapeHtml(msg.modelId || targetModel)}</span>`;
      showToast('ok', `In-Browser WebGPU LLM Ready: ${msg.modelId || targetModel}`);
    } else if (msg.type === 'error') {
      if (box) box.innerHTML = `<span class="pill pill-danger">${escapeHtml(msg.error || 'WebGPU Error')}</span>`;
      showToast('err', msg.error || 'WebGPU initialization failed.');
    }
  };
  w.postMessage({ type: 'init', modelId: targetModel, airGapMode: false });
}

export async function detectLocalModelsUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const [res, hw] = await Promise.all([
      api<{
        ollama: { running: boolean; baseUrl: string; models: string[] };
        lmStudio: { running: boolean; baseUrl: string; models: string[] };
        llamaCpp?: { running: boolean; baseUrl: string; models: string[] };
        janAi?: { running: boolean; baseUrl: string; models: string[] };
        servers?: Array<{ id: string; label: string; running: boolean; baseUrl: string; models: string[] }>;
      }>('/api/settings/detect-local-models', { method: 'POST', body: '{}' }),
      api<{
        totalRamGB: number;
        maxVramMB: number;
        recommendedWebLlmModel: string;
        recommendedWebLlmLabel: string;
        airGapMode: boolean;
      }>('/api/settings/hardware').catch(() => null)
    ]);
    const box = document.getElementById('localModelsDetectBox');
    const provSel = document.getElementById('dialProvider') as HTMLSelectElement | null;
    const baseEl = document.getElementById('dialBaseUrl') as HTMLInputElement | null;

    if (res.ollama?.running && res.ollama.models.length > 0) {
      state.modelCatalog.ollama = res.ollama.models;
      if (provSel) provSel.value = 'ollama';
      if (baseEl) baseEl.value = res.ollama.baseUrl;
      populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', res.ollama.models[0]);
      if (box) box.innerHTML = `<span class="pill pill-ok">100% Offline Air-Gapped ✓ · Ollama (:11434 · ${res.ollama.models.length} models)</span>`;
      showToast('ok', `Detected Ollama with ${res.ollama.models.length} local model(s).`);
      return;
    }
    if (res.lmStudio?.running) {
      state.modelCatalog.lmstudio = res.lmStudio.models.length > 0 ? res.lmStudio.models : ['local-model'];
      if (provSel) provSel.value = 'lmstudio';
      if (baseEl) baseEl.value = res.lmStudio.baseUrl;
      populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', state.modelCatalog.lmstudio[0]);
      if (box) box.innerHTML = `<span class="pill pill-ok">100% Offline Air-Gapped ✓ · LM Studio (:1234)</span>`;
      showToast('ok', `Detected LM Studio server (${res.lmStudio.models.length} loaded).`);
      return;
    }
    const extraRunning = (res.servers || []).find((sv) => sv.running);
    if (extraRunning) {
      const models = extraRunning.models.length > 0 ? extraRunning.models : ['local-model'];
      state.modelCatalog['openai-compatible'] = models;
      if (provSel) provSel.value = 'openai-compatible';
      if (baseEl) baseEl.value = extraRunning.baseUrl;
      populateModelDropdown('dialProvider', 'dialModel', 'dialCustomModel', models[0]);
      if (box) box.innerHTML = `<span class="pill pill-ok">100% Offline Air-Gapped ✓ · ${escapeHtml(extraRunning.label)}</span>`;
      showToast('ok', `Detected ${extraRunning.label} (${models.length} loaded).`);
      return;
    }
    if (box) {
      const hwHint = hw ? ` Hardware: ${hw.totalRamGB}GB RAM / ${hw.maxVramMB}MB VRAM → Suggested: ${hw.recommendedWebLlmLabel}.` : '';
      box.innerHTML = `<span class="muted">No local server found on :11434 / :1234 / :8080 / :1337.${escapeHtml(hwHint)}</span>`;
      if (hw && !hw.airGapMode && 'gpu' in navigator) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-xs btn-secondary';
        btn.style.marginInlineStart = '8px';
        btn.textContent = `Load WebGPU (${hw.recommendedWebLlmModel.split('-')[0]})`;
        btn.onclick = () => void launchWebGpuLocalModelUi(hw.recommendedWebLlmModel, hw.airGapMode);
        box.appendChild(btn);
      }
    }
    showToast('info', 'No local LLM server detected on 127.0.0.1.');
  });
}

export async function exportWorkspaceBackupUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const data = await api('/api/backup/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `codepulse-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    showToast('ok', 'Exported sanitized workspace & DB backup (secrets excluded).');
  });
}

export async function restoreWorkspaceBackupUi(inputEl?: HTMLInputElement | null, onDone?: () => Promise<void>): Promise<void> {
  const el = inputEl || (document.getElementById('restoreBackupFileInput') as HTMLInputElement | null);
  if (!el) return;
  if (!el.files || el.files.length === 0) {
    el.onchange = () => { void restoreWorkspaceBackupUi(el, onDone); };
    el.click();
    return;
  }
  const file = el.files[0];
  if (!file) return;
  try {
    const text = await file.text();
    const payload = JSON.parse(text);
    const res = await api<{ restoredRepos?: number; restoredSettings?: number; error?: string }>('/api/backup/restore', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (res.error) { showToast('err', res.error); return; }
    showToast('ok', `Restored ${res.restoredRepos ?? 0} repo(s) and ${res.restoredSettings ?? 0} setting(s).`);
    if (onDone) await onDone();
  } catch (err) {
    showToast('err', `Invalid backup JSON: ${(err as Error).message}`);
  } finally {
    el.value = '';
  }
}

export async function importAirGapBundleUi(inputEl?: HTMLInputElement | null): Promise<void> {
  const el = inputEl || (document.getElementById('importAirGapFileInput') as HTMLInputElement | null);
  if (!el) return;
  if (!el.files || el.files.length === 0) {
    el.onchange = () => { void importAirGapBundleUi(el); };
    el.click();
    return;
  }
  const file = el.files[0];
  if (!file) return;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let bin = '';
    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]!);
    const zipBase64 = btoa(bin);
    const res = await api<{ ok?: boolean; extractedFilesCount?: number; error?: string }>('/api/airgap/import', {
      method: 'POST',
      body: JSON.stringify({ zipBase64 })
    });
    if (res.error) { showToast('err', res.error); return; }
    showToast('ok', `Imported ${res.extractedFilesCount ?? 0} Air-Gap file(s) into user cache.`);
  } catch (err) {
    showToast('err', `Air-Gap bundle import failed: ${(err as Error).message}`);
  } finally {
    el.value = '';
  }
}

export async function prewarmEmbeddingsModelUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ ok?: boolean; result?: { status?: string; error?: string }; error?: string }>('/api/models/prewarm', {
      method: 'POST',
      body: JSON.stringify({})
    });
    if (res.error) { showToast('err', res.error); return; }
    if (res.result?.status === 'skipped_offline') {
      showToast('info', res.result.error || 'Skipped Pre-Warmer: Air-Gap / Offline mode active.');
      return;
    }
    if (res.ok) {
      showToast('ok', 'Local semantic search model cached in user directory.');
    } else {
      showToast('err', res.result?.error || 'Could not cache model.');
    }
  });
}

export async function loadCreditsRegistryUi(): Promise<void> {
  const contribsEl = document.getElementById('creditsContributorsList');
  const ecoEl = document.getElementById('creditsEcosystemsList');
  if (!contribsEl || !ecoEl) return;

  contribsEl.innerHTML = '<div class="muted">Loading contributors...</div>';
  try {
    const res = await api<{
      contributors: Array<{
        canonicalHandle: string;
        displayName: string;
        role: string;
        firstCommitAt: string;
        commitCount: number;
        profileUrl?: string;
      }>;
      ecosystems: Array<{ name: string; license: string; purpose: string; url: string }>;
    }>('/api/credits');

    const contribs = res.contributors || [];
    contribsEl.innerHTML =
      contribs.length === 0
        ? '<div class="muted">No contributor history found.</div>'
        : contribs
            .map(
              (c, idx) => `
          <div class="list-item">
            <div class="finding-top">
              <strong>#${idx + 1} · ${escapeHtml(c.displayName)}</strong>
              <span class="row-gap">
                <span class="pill pill-accent">${escapeHtml(c.role)}</span>
                <span class="pill pill-muted mono">${c.commitCount} commit(s)</span>
              </span>
            </div>
            <div class="muted mono" style="font-size:11px">
              @${escapeHtml(c.canonicalHandle)} · Since ${escapeHtml(c.firstCommitAt.slice(0, 10))}
              ${c.profileUrl ? ` · <a href="${escapeHtml(c.profileUrl)}" target="_blank" rel="noopener">GitHub Profile</a>` : ''}
            </div>
          </div>`
            )
            .join('');

    const ecosystems = res.ecosystems || [];
    ecoEl.innerHTML = ecosystems
      .map(
        (e) => `
      <div class="list-item">
        <div class="finding-top">
          <strong>${escapeHtml(e.name)}</strong>
          <span class="pill pill-ok mono">${escapeHtml(e.license)}</span>
        </div>
        <div class="muted" style="font-size:11.5px">${escapeHtml(e.purpose)}</div>
      </div>`
      )
      .join('');
  } catch (err) {
    contribsEl.innerHTML = `<div class="muted" style="color:var(--red)">${escapeHtml((err as Error).message)}</div>`;
  }
}
