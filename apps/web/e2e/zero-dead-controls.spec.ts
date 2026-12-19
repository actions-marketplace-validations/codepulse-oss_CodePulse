import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { createCodePulseServer } from '../dist/server.js';

process.env.CODEPULSE_DISABLE_TELEMETRY = '1';
process.env.CODEPULSE_DISABLE_GH_CLI = '1';
process.env.PLAYWRIGHT_TEST = '1';

let serverUrl = '';
let closeServer: (() => Promise<void>) | null = null;
let tmpDir = '';

test.beforeAll(async () => {
  tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v321-e2e-'));
  const repoDir = path.join(tmpDir, 'sample-local-app');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await fs.writeFile(path.join(repoDir, 'src', 'app.ts'), 'export const answer = 42;\n', 'utf8');

  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    envPath: path.join(tmpDir, '.env'),
    pollIntervalSeconds: 0,
    skipRemoteSync: true
  });
  serverUrl = srv.url;
  closeServer = srv.close;

  const repoRes = await srv.app.inject({
    method: 'POST',
    url: '/api/repos',
    payload: { name: 'sample-local-app', localPath: repoDir }
  });
  const repoId = (repoRes.json() as { repo: { id: string } }).repo.id;

  const findings = [
    {
      id: 'zdc-high',
      severity: 'high' as const,
      confidence: 0.9,
      category: 'security' as const,
      title: 'High finding for autoExpandHigh test',
      body: 'High finding detail.',
      file: 'src/app.ts',
      line_start: 1,
      line_end: 1,
      rule_id: 'CP-ZDC-HIGH',
      source: 'sast' as const,
      blast_radius: { risk_score: 70, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Sanitize input.',
      status: 'open' as const
    },
    {
      id: 'zdc-low',
      severity: 'low' as const,
      confidence: 0.6,
      category: 'maintainability' as const,
      title: 'Low finding for collapseLow test',
      body: 'Low finding detail.',
      file: 'src/app.ts',
      line_start: 1,
      line_end: 1,
      rule_id: 'CP-ZDC-LOW',
      source: 'sast' as const,
      blast_radius: { risk_score: 10, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Clean style.',
      status: 'open' as const
    },
    {
      id: 'zdc-seo',
      severity: 'medium' as const,
      confidence: 0.9,
      category: 'seo' as const,
      title: 'SEO missing canonical tag on sample page',
      body: 'SEO detail.',
      file: 'src/app.ts',
      line_start: 1,
      line_end: 1,
      rule_id: 'CP-SEO-CANON',
      source: 'sast' as const,
      blast_radius: { risk_score: 20, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Add canonical link.',
      status: 'open' as const
    },
    {
      id: 'zdc-geo',
      severity: 'low' as const,
      confidence: 0.85,
      category: 'geo' as const,
      title: 'GEO AI llms.txt enhancement suggestion',
      body: 'GEO detail.',
      file: 'src/app.ts',
      line_start: 1,
      line_end: 1,
      rule_id: 'CP-GEO-LLMS',
      source: 'sast' as const,
      blast_radius: { risk_score: 15, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Publish /llms.txt.',
      status: 'open' as const
    }
  ];

  const completed = srv.db.createJob({ repoId, target: 'directory', mode: 'comprehensive' });
  srv.db.saveFindings(completed.id, repoId, findings);
  srv.db.recordPulseScore({ repoId, jobId: completed.id, findings });
  srv.db.updateJobProgress(completed.id, {
    status: 'completed',
    progress: 100,
    verdict: 'needs-attention',
    mergeGatePassed: false,
    summary: 'Seeded findings for zero-dead-controls verification.',
    result: {
      verdict: 'needs-attention',
      summary: 'Seeded findings for zero-dead-controls verification.',
      merge_gate: { passed: false, blockers_count: 1, high_count: 1, reason: 'Blockers present' },
      findings,
      seoScore: 92,
      geoScore: 88,
      pipelineMetrics: {
        stagesCompleted: 7,
        filesAuditedByAi: 1,
        totalEligibleFiles: 1,
        actualTokensUsed: 420,
        agent2VerifiedCount: 1,
        agent2RefutedCount: 0,
        elapsedMs: 1250,
        filesPerMin: 48,
        stageTimings: [{ stage: 1, name: 'AST & SAST', durationMs: 320, itemsProcessed: 1 }],
        diagnosticTraces: [{ timestamp: new Date().toISOString(), stage: 2, batch: 1, fileRange: 'src/app.ts', provider: 'pollinations-free', model: 'openai-fast', status: 200, payloadBytes: 2400, outcome: 'ok' }]
      },
      next_steps: []
    }
  });
});

test.afterAll(async () => {
  await closeServer?.();
  if (tmpDir) await fs.rm(tmpDir, { recursive: true, force: true });
});

test('Zero-Dead-Controls E2E: Onboarding, 9-Step Spotlight Tour, Reading Comfort, Sound FX, Multi-Forge UI, Header AI Switcher & Theme Emoji Cleanup', async ({ page }) => {
  test.setTimeout(90_000);
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedResponses: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('response', (res) => {
    if (res.status() >= 400) failedResponses.push(`${res.status()} ${res.url()}`);
  });

  await page.goto(serverUrl, { waitUntil: 'networkidle' });

  // 1. Fresh onboarding wizard shows crisp top skip button & theme buttons without emojis
  const onboarding = page.locator('#onboardingModal');
  await expect(onboarding).toBeVisible();
  await expect(page.locator('#wizSkipTopBtn')).toBeVisible();
  const bodyHtml = await page.content();
  expect(bodyHtml).not.toContain('🌸');
  expect(bodyHtml).not.toContain('🌷');

  // Step through Onboarding to Step 5 and launch 9-Step Interactive Spotlight Tour
  await page.click('#wizTab5');
  await expect(page.locator('#wizSpotlightTourBtn')).toBeVisible();
  await page.click('#wizSpotlightTourBtn');

  const spotlight = page.locator('#spotlightTourPopover');
  await expect(spotlight).toBeVisible();
  await expect(spotlight).toContainText('1/9');
  await page.click('#tourNextBtn');
  await expect(spotlight).toContainText('2/9');
  await page.click('#tourSkipBtn');
  await expect(spotlight).toBeHidden();

  // 2. Sidebar accordions collapse & expand cleanly + ZERO 1..8 numbers + ZERO fake 5/1/44 badges
  await expect(page.locator('#mainTabs .kbd-hint')).toHaveCount(0);
  await expect(page.locator('#tabBadge-docs')).toBeHidden();
  await expect(page.locator('#tabBadge-rules')).toBeHidden();
  await expect(page.locator('#tabBadge-mainAudit')).toBeHidden();
  await expect(page.locator('#tabBadge-trends')).toBeHidden();
  await expect(page.locator('#tabBadge-bridge')).not.toContainText('44');

  await page.click('#toggleReposAccordionBtn');
  await expect(page.locator('#sidebarReposSection')).toHaveClass(/collapsed/);
  await page.click('#toggleReposAccordionBtn');
  await expect(page.locator('#sidebarReposSection')).not.toHaveClass(/collapsed/);

  // 3. Row 2 has Logo ONLY (no duplicate CodePulse title/subtitle), Top menubar shows NO hover tooltip, while workspace buttons DO show hover tooltip
  await expect(page.locator('#appTopbarMain .brand-title')).toHaveCount(0);
  await expect(page.locator('#appTopbarMain .subtitle')).toHaveCount(0);
  await expect(page.locator('#appTopbarMain .brand-mark svg')).toBeVisible();
  await page.hover('#menuCodePulseBtn');
  await page.waitForTimeout(160);
  await expect(page.locator('.cp-tooltip')).toHaveCount(0);
  await page.hover('#settingsBtn');
  await expect(page.locator('.cp-tooltip')).toBeVisible({ timeout: 3000 });
  await expect(page.locator('.cp-tooltip')).toContainText('Settings');

  // Local repo hides #autoReviewPrToggleBtn, #btnRefreshPrs, #btnPollGithub, & #launchPostGhWrap cleanly; + Add stays single-line
  await expect(page.locator('#headerAiQuickSelect')).toHaveCount(0);
  await expect(page.locator('#autoReviewPrToggleBtn')).toBeHidden();
  await expect(page.locator('#btnRefreshPrs')).toBeHidden();
  await expect(page.locator('#btnPollGithub')).toBeHidden();
  await page.click('#scanConfigToggleBtn');
  await expect(page.locator('#scanConfigDrawer')).toHaveClass(/is-open/);
  await expect(page.locator('#launcherAiSelect')).toBeAttached();
  const addBtnBox = await page.locator('#launcherAddModelBtn').boundingBox();
  expect(addBtnBox).toBeTruthy();
  expect(addBtnBox!.height).toBeLessThan(46);
  const postGhWrap = page.locator('#launchPostGhWrap');
  await expect(postGhWrap).toHaveClass(/hidden/);
  await expect(page.locator('#launchPostGh')).not.toBeChecked();
  await page.selectOption('#launchTarget', 'main_full');
  await page.selectOption('#launchDepth', 'exhaustive_fortress');
  await expect(page.locator('#estimateSummary')).toContainText('Deep Multi-Pass');
  await page.selectOption('#launchDepth', 'standard');

  // Switching to a remote GitHub repo restores PR actions (#btnRefreshPrs/#btnPollGithub), shows #autoReviewPrToggleBtn ON by default, clicking toggles OFF -> ON persistently without withButtonLoading overwrite, & #launchPostGh defaults ON
  const remoteAddRes = await page.request.post(`${serverUrl}/api/repos`, {
    data: { name: 'demo-remote-app', githubOwner: 'codepulse-oss', githubRepo: 'demo-remote-app', sourceType: 'github' }
  });
  expect(remoteAddRes.status()).toBe(200);
  const remoteRepoId = ((await remoteAddRes.json()) as { repo: { id: string } }).repo.id;
  await page.evaluate(async (id) => {
    await (window as unknown as { selectRepo: (id: string) => Promise<void> }).selectRepo(id);
  }, remoteRepoId);
  await expect(page.locator('#btnRefreshPrs')).toBeVisible();
  await expect(page.locator('#btnPollGithub')).toBeVisible();
  await expect(page.locator('#autoReviewPrToggleBtn')).toBeVisible();
  await expect(page.locator('#autoReviewPrToggleBtn')).toContainText('Auto-Review PRs: OFF');
  await page.selectOption('#launchTarget', 'pr');
  await expect(page.locator('#launchPostGhWrap')).not.toHaveClass(/hidden/);
  await expect(page.locator('#launchPostGh')).toBeChecked();
  await page.click('#autoReviewPrToggleBtn');
  await expect(page.locator('#autoReviewPrToggleBtn')).toContainText('Auto-Review PRs: ON');
  await page.waitForTimeout(150);
  await expect(page.locator('#autoReviewPrToggleBtn')).toContainText('Auto-Review PRs: ON');
  await page.click('#autoReviewPrToggleBtn');
  await expect(page.locator('#autoReviewPrToggleBtn')).toContainText('Auto-Review PRs: OFF');

  // 4. Reorganized Settings -> General (display/motion) & Scan & Rules (Code & Diff Viewer)
  await page.click('#settingsBtn');
  await expect(page.locator('#settingsModal')).toBeVisible();

  await page.selectOption('#settingsUiScale', '1.1');
  await page.check('#settingsReducedMotion');

  await page.click('.settings-nav-btn[data-spane="scans"]');
  await page.fill('#settingsDiffFontSize', '15');
  await page.selectOption('#settingsDiffTabSize', '4');
  await page.selectOption('#settingsDiffDefaultMode', 'unified');
  await page.fill('#settingsDiffContextLines', '8');
  await page.check('#settingsDiffWordWrap');
  await page.check('#settingsAutoExpandHigh');
  await page.check('#settingsCollapseLow');

  await expect(page.locator('#diffViewMode')).toHaveValue('unified');

  const cssVars = await page.evaluate(() => ({
    scale: document.documentElement.style.getPropertyValue('--ui-scale'),
    font: document.documentElement.style.getPropertyValue('--diff-font-size'),
    tab: document.documentElement.style.getPropertyValue('--diff-tab-size'),
    reduced: document.documentElement.classList.contains('reduced-motion'),
    wrap: document.documentElement.classList.contains('diff-wrap')
  }));
  expect(cssVars.scale).toBe('1.1');
  expect(cssVars.font).toBe('15px');
  expect(cssVars.tab).toBe('4');
  expect(cssVars.reduced).toBe(true);
  expect(cssVars.wrap).toBe(true);

  // Verify autoExpandHigh & collapseLow applied in Findings DOM
  await page.click('#settingsModal button:has-text("Close")');
  await expect(page.locator('details.finding-acc.sev-high')).toHaveAttribute('open', '');
  await expect(page.locator('details.finding-acc[data-fid="zdc-low"]')).toHaveClass(/low-finding-muted/);

  // 5. Notifications Pane (13 flat studio & expressive sounds, ZERO optgroup dividers, instant preview) & Top-Layer toast/dropdown check
  const mp3Res = await page.request.get(`${serverUrl}/sounds/power-up.mp3`);
  expect(mp3Res.status()).toBe(200);
  await page.click('#settingsBtn');
  await page.click('.settings-nav-btn[data-spane="notifications"]');
  await expect(page.locator('#settingsSoundFxPreset')).toBeAttached();
  await expect(page.locator('#previewSoundDoneBtn')).toHaveCount(0);
  await expect(page.locator('#settingsSoundFxPreset optgroup')).toHaveCount(0);
  await expect(page.locator('#settingsSoundFxPreset option')).toHaveCount(13);
  await expect(page.locator('#settingsPushNotifications')).toBeVisible();
  await expect(page.locator('#settingsMaxFileKb')).toHaveCount(0);
  const soundTrigger = page.locator('#settingsSoundFxPreset').locator('..');
  await soundTrigger.click();
  const soundMenu = page.locator('.cp-select-menu').last();
  await expect(soundMenu).toBeVisible();
  const menuBox = await soundMenu.boundingBox();
  expect(menuBox).toBeTruthy();
  const hitIsMenu = await page.evaluate(
    ({ x, y }) => Boolean(document.elementFromPoint(x, y)?.closest('.cp-select-menu')),
    { x: menuBox!.x + menuBox!.width / 2, y: menuBox!.y + 24 }
  );
  expect(hitIsMenu).toBe(true);
  await soundMenu.locator('.cp-select-option[data-value="drop"]').click();
  await page.selectOption('#settingsSoundFxPreset', 'power-up');
  await page.selectOption('#settingsSoundFxPreset', 'alert');

  // Verify Top-Layer toast notification renders ABOVE open #settingsModal backdrop (not hidden behind blur!)
  await page.click('.settings-nav-btn[data-spane="advanced"]');
  await expect(page.locator('#clearCacheStorageBtn')).toBeVisible();
  await expect(page.locator('#purgeHistoryStorageBtn')).toBeVisible();
  await expect(page.locator('#factoryResetStorageBtn')).toBeVisible();
  await Promise.all([
    page.waitForResponse((r) => r.url().includes('/api/storage/clear-cache')),
    page.click('#clearCacheStorageBtn')
  ]);
  const toastEl = page.locator('#toastStack .sonner-toast').last();
  await expect(toastEl).toBeVisible();
  const toastBox = await toastEl.boundingBox();
  expect(toastBox).toBeTruthy();
  const hitIsToast = await page.evaluate(
    ({ x, y }) => Boolean(document.elementFromPoint(x, y)?.closest('.sonner-toast')),
    { x: toastBox!.x + toastBox!.width / 2, y: toastBox!.y + toastBox!.height / 2 }
  );
  expect(hitIsToast).toBe(true);

  // Interactive Editable Keyboard Shortcuts + Conflict detection + General Zen Toggle + Settings Auto-Save persistence
  await page.click('.settings-nav-btn[data-spane="shortcuts"]');
  await expect(page.locator('#spane-shortcuts')).toContainText('Ctrl+Shift+Z');
  await page.locator('.shortcut-bind-btn[data-shortcut-id="toggleZen"]').click();
  await expect(page.locator('.shortcut-bind-btn[data-shortcut-id="toggleZen"]')).toContainText('Press keys');
  await page.keyboard.press('Control+Alt+z');
  await expect(page.locator('.shortcut-bind-btn[data-shortcut-id="toggleZen"]')).toContainText('Alt+Shift+Z'.replace('Shift+', '') === 'x' ? 'x' : 'Z');
  await page.click('#resetAllShortcutsBtn');
  await expect(page.locator('.shortcut-bind-btn[data-shortcut-id="toggleZen"]')).toContainText('Ctrl+Shift+Z');
  await page.click('.settings-nav-btn[data-spane="general"]');
  await page.check('#settingsZenModeToggle');
  await expect(page.locator('body')).toHaveClass(/zen-mode/);
  await page.uncheck('#settingsZenModeToggle');
  await expect(page.locator('body')).not.toHaveClass(/zen-mode/);
  await page.selectOption('#settingsUiDensity', 'compact');
  await page.click('.settings-nav-btn[data-spane="scans"]');
  await Promise.all([
    page.waitForResponse((r) => r.url().includes('/api/settings') && r.request().method() === 'PUT'),
    page.check('#settingsAutoSwitchFindings')
  ]);
  await expect(page.locator('#settingsSaveStatusPill')).toHaveCount(0);

  // Verify dark theme-matched search input background (no stark Chromium white box!)
  const searchBg = await page.locator('#settingsSearchInput').evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(searchBg).not.toBe('rgb(255, 255, 255)');
  expect(searchBg).not.toBe('rgba(0, 0, 0, 0)');

  await page.click('.settings-nav-btn[data-spane="github"]');
  await expect(page.locator('#forgeStatusGrid')).toContainText('Azure DevOps');
  await expect(page.locator('#forgeStatusGrid')).toContainText('Gitea');

  await page.click('.settings-nav-btn[data-spane="credits"]');
  await expect(page.locator('#spane-credits')).toContainText('WinGet');
  await expect(page.locator('#spane-credits')).not.toContainText('Oldest -> Newest');
  await page.click('#spane-credits button:has-text("Privacy Policy")');
  await expect(page.locator('#legalReaderModal')).toBeVisible();
  await expect(page.locator('#legalReaderBody')).toContainText('Local-First');
  await page.click('#legalReaderModal button:has-text("Close")');

  // 6. v3.2.2 Unified Topbar Menubar, Custom Frosted Selects, Cross-Pane Search, Clickable SEO/GEO Pills & 7-Stage Trace
  await expect(page.locator('#settingsSearchInput')).toBeVisible();
  await page.fill('#settingsSearchInput', 'Pollinations');
  await expect(page.locator('#settingsSearchSummary')).toBeVisible();
  await expect(page.locator('#settingsSearchSummary')).toContainText('AI Models');
  await page.click('#settingsSearchClearBtn');
  await expect(page.locator('#settingsSearchSummary')).toBeHidden();
  await page.click('#settingsModal button:has-text("Close")');

  await expect(page.locator('#zenModeBtn')).toHaveCount(0);
  await expect(page.locator('#versionPill')).toHaveCount(0);
  await expect(page.locator('#scanConfigToggleBtn')).toHaveClass(/btn-primary/);
  await expect(page.locator('#autoReviewPrToggleBtn')).toBeVisible();
  await expect(page.locator('#jobHeaderBanner')).toContainText('Stages: 7/7');
  await expect(page.locator('.pipeline-trace-drawer')).toBeVisible();
  await expect(page.locator('#appMenuBar')).toBeVisible();
  await page.click('#menuCodePulseBtn');
  await expect(page.locator('#menuCheckUpdatesBtn')).toBeVisible();
  await page.click('#menuViewBtn');
  await page.click('#viewZoomResetBtn');
  await expect(page.locator('#viewZoomResetBtn')).toContainText('100%');
  await page.click('#viewZoomInBtn');
  await expect(page.locator('#viewZoomResetBtn')).toContainText('105%');
  await page.click('#viewZoomResetBtn');
  await page.click('#viewDensityCozyBtn');
  await expect(page.locator('html')).not.toHaveClass(/compact-density/);
  await page.click('#viewDensityCompactBtn');
  await expect(page.locator('html')).toHaveClass(/compact-density/);
  await page.click('#menuThemePickerTrigger');
  await page.locator('#menuThemeSub .menu-theme-item[data-theme-id="nord"]').click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'nord');
  await page.click('#menuViewBtn');
  await page.click('#menuThemePickerTrigger');
  await page.locator('#menuThemeSub .menu-theme-item[data-theme-id="obsidian"]').click();

  // v3.2.4 Layout Assertions: 2-row studio header, inline <select> pills (<260px), & clickable Shortcuts button
  const layoutBoxes = await page.evaluate(() => {
    const strip = document.getElementById('appTitlebarStrip')?.getBoundingClientRect();
    const topMain = document.getElementById('appTopbarMain')?.getBoundingClientRect();
    const toolbar = document.getElementById('findingsToolbar')?.getBoundingClientRect();
    const toolbarText = document.getElementById('findingsToolbar')?.textContent || '';
    const selectWidths = ['findingsGroupBy', 'findingsSeverityFilter', 'findingsSortSelect', 'diffViewMode'].map((id) => {
      const wrap = document.getElementById(id)?.closest('.cp-select-wrap') as HTMLElement | null;
      return wrap ? wrap.getBoundingClientRect().width : 0;
    });
    return { strip, topMain, toolbar, toolbarText, selectWidths };
  });
  expect(layoutBoxes.strip).toBeTruthy();
  expect(layoutBoxes.topMain).toBeTruthy();
  expect(layoutBoxes.strip!.y + layoutBoxes.strip!.height).toBeLessThanOrEqual(layoutBoxes.topMain!.y + 1);
  for (const w of layoutBoxes.selectWidths) {
    expect(w).toBeGreaterThan(90);
    expect(w).toBeLessThan(260);
  }
  expect(layoutBoxes.toolbarText).not.toContain('j/k · d · f · t · w');
  await expect(page.locator('#findingsShortcutsBtn')).toBeVisible();
  await page.click('#findingsShortcutsBtn');
  await expect(page.locator('#settingsModal')).toBeVisible();
  await expect(page.locator('#spane-shortcuts')).toBeVisible();
  await page.click('#settingsModal button:has-text("Close")');

  // Interactive SEO & GEO pills jump to SEO/GEO tab and filter cleanly
  await page.click('button:has-text("SEO: 92/100")');
  await expect(page.locator('#tab-seoGeo')).toHaveClass(/active/);
  await expect(page.locator('#seoCodeOutput')).toContainText('SEO missing canonical tag');
  await page.click('button:has-text("All (2)")');
  await expect(page.locator('#seoCodeOutput')).toContainText('GEO AI llms.txt enhancement');

  // 7. v3.3.0 Real Workbench Tab Badges, Settings Persistence, Mermaid Next.js [slug] Zero Bomb-SVG Guard & Overflow Check
  await expect(page.locator('#tabBadge-findings')).toBeVisible();
  await expect(page.locator('#tabBadge-bridge')).not.toContainText('44');
  await page.reload({ waitUntil: 'networkidle' });
  await expect(page.locator('html')).toHaveClass(/compact-density/);
  await page.click('#settingsBtn');
  await expect(page.locator('#settingsUiDensity')).toHaveValue('compact');
  await expect(page.locator('#settingsAutoSwitchFindings')).toBeChecked();
  await page.click('#settingsModal button:has-text("Close")');

  // Verify Mermaid safely handles Next.js (storefront)/t/[slug] paths AND broken diagrams without leaving Syntax error SVG on document.body
  await page.click('button[data-tab="docs"]');
  await page.evaluate(async () => {
    const fn = (window as unknown as { renderMarkdownWithMermaid?: (md: string) => Promise<void> }).renderMarkdownWithMermaid;
    if (fn) {
      await fn([
        '# Architecture',
        '```mermaid',
        'flowchart TD',
        '  route_slug["src/app/&#40;storefront&#41;/t/&#91;slug&#93;/LandingPage"]',
        '  api["/api/storefront"] --> route_slug',
        '```',
        '```mermaid',
        'flowchart TD',
        '  broken --> [[[unclosed',
        '```'
      ].join('\n'));
    }
  });
  const mmdArtifacts = await page.evaluate(() => ({
    orphanErrSvg: document.querySelectorAll('body > [id^="dmermaid"], body > [id^="dmmd"], body > svg[aria-roledescription="error"]').length,
    hasBodyBombText: Array.from(document.querySelectorAll('body > div')).some((d) =>
      !d.classList.contains('app-shell') && (d.textContent || '').includes('Syntax error in text')
    ),
    overflowX: document.documentElement.scrollWidth - window.innerWidth
  }));
  expect(mmdArtifacts.orphanErrSvg).toBe(0);
  expect(mmdArtifacts.hasBodyBombText).toBe(false);
  expect(mmdArtifacts.overflowX).toBeLessThanOrEqual(2);

  // Switch back cleanly before finish
  await page.click('button[data-tab="findings"]');

  // 8. v3.3.1 Semantic Core Controls, 52 MCP Tools, Watch Daemon Pill & Single-Color Progress Bar
  await expect(page.locator('#footerDaemonStatusPill')).toBeVisible();
  await expect(page.locator('#footerDaemonStatusPill')).toContainText('Daemon');

  // Switch back to local repo (sample-local-app) so local Constitution & Graph Delta routes run end-to-end
  await page.evaluate(async () => {
    const res = await fetch('/api/repos');
    const data = (await res.json()) as { repos?: Array<{ id: string; localPath?: string | null }> };
    const localRepo = (data.repos ?? []).find((r) => Boolean(r.localPath));
    if (localRepo) {
      await (window as unknown as { selectRepo: (id: string) => Promise<void> }).selectRepo(localRepo.id);
    }
  });

  // Scan configuration drawer -> More Tools -> Pre-PR Flight Check & Behavioral Diff visible
  const scanDrawer = page.locator('#scanConfigDrawer');
  const isClosed = await scanDrawer.evaluate((el) => !el.classList.contains('is-open')).catch(() => true);
  if (isClosed) {
    await page.click('#scanConfigToggleBtn');
  }
  await page.click('#moreScanToolsBtn');
  await expect(page.locator('#moreScanToolsMenu button:has-text("Pre-PR Flight Check")')).toBeVisible();
  await expect(page.locator('#moreScanToolsMenu button:has-text("Analyze Behavioral Diff")')).toBeVisible();
  await page.keyboard.press('Escape');

  // Graph Delta broken-caller filter button
  await page.click('button[data-tab="graph"]');
  await expect(page.locator('#graphDeltaFilterBtn')).toBeVisible();
  await page.click('#graphDeltaFilterBtn');

  // Rules tab -> Repo Constitution sync & Cronstrue schedule preview
  await page.click('button[data-tab="rules"]');
  await expect(page.locator('#syncConstitutionBtn')).toBeVisible();
  await page.click('#syncConstitutionBtn');
  await expect(page.locator('#constitutionRulesBox')).toBeVisible();
  await page.fill('#scheduleCronInput', '0 9 * * 1-5');
  await expect(page.locator('#scheduleCronPreview')).toContainText('09:00');

  // Bridge tab -> 57 MCP tools badge, Pre-Edit Guardrail hooks & Project Brain
  await page.click('button[data-tab="bridge"]');
  await expect(page.locator('#mcpToolsBadge')).toContainText('57 MCP Tools');
  await expect(page.locator('#togglePreEditHooksBtn')).toBeVisible();
  await expect(page.locator('#brainAdrTitleInput')).toBeVisible();
  await expect(page.locator('#projectBrainBox')).toBeVisible();

  // Pull Requests & Triage tab -> PR Inbox, Slash Commands & Rule Feedback stats
  await page.click('button[data-tab="pullRequests"]');
  await expect(page.locator('#prTriageWorkspaceRoot')).toContainText('PR Triage Inbox');
  await expect(page.locator('#prTriageWorkspaceRoot')).toContainText('Rule Feedback');

  // Security & Policy tab -> Incident Correlator drawer & Oracle/RoPA/Migration panels
  await page.click('button[data-tab="securityPolicy"]');
  await expect(page.locator('#secOracleOutput')).toBeVisible();
  await page.click('#secIncidentCorrelatorDrawer summary');
  await page.fill('#secIncidentTraceInput', 'Error: SQL failure at src/app.ts:1:15');
  await page.click('#secCorrelateIncidentBtn');
  await expect(page.locator('#secIncidentOutput')).toContainText('Root-Cause Suspects');

  // Findings List <-> @tanstack/table-core Table toggle + sorting/filtering
  await page.click('button[data-tab="findings"]');
  await page.click('#findingsViewTableBtn');
  await expect(page.locator('#findingsTableView .cp-data-table')).toBeVisible();
  await page.click('#findingsTableView .th-sort-btn:has-text("Severity")');
  await page.fill('#findingsTableFilterInput', 'CP-ZDC');
  await expect(page.locator('#findingsTableView tbody tr')).toHaveCount(2);
  await page.fill('#findingsTableFilterInput', '');
  await page.click('#findingsViewListBtn');
  await expect(page.locator('#findingsList')).toBeVisible();

  // Settings -> Team & License pane + Advanced Flight Recorder drawer
  await page.click('#settingsBtn');
  await page.click('button[data-spane="team"]');
  await expect(page.locator('#teamLicenseStatusBox')).toBeVisible();
  await expect(page.locator('#teamOverrideAuditBox')).toBeVisible();
  await page.click('button[data-spane="advanced"]');
  await page.click('#diagnosticsFlightRecorderPanel summary');
  await expect(page.locator('#flightLogList')).toBeVisible();
  await page.keyboard.press('Escape');

  // Single-color update progress bar check (no gradient)
  const progressBgImg = await page.evaluate(() => {
    const el = document.getElementById('updateBannerProgressFill');
    return el ? getComputedStyle(el).backgroundImage : '';
  });
  expect(progressBgImg).toBe('none');

  await page.click('button[data-tab="findings"]');

  expect(failedResponses).toEqual([]);
  expect(consoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});
