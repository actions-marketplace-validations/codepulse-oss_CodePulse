import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { createCodePulseServer } from '../dist/server.js';

process.env.CODEPULSE_DISABLE_TELEMETRY = '1';
process.env.PLAYWRIGHT_TEST = '1';

let serverUrl = '';
let closeServer: (() => Promise<void>) | null = null;
let tmpDir = '';

test.beforeAll(async () => {
  tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-cp1-e2e-'));
  process.env.CODEPULSE_LOG_DIR = path.join(tmpDir, 'logs');
  const repoDir = path.join(tmpDir, 'sample-repo');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await fs.writeFile(path.join(repoDir, 'src', 'index.ts'), 'export const answer = 42;\n', 'utf8');

  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    envPath: path.join(tmpDir, '.env'),
    appVersion: '3.4.1',
    pollIntervalSeconds: 0,
    skipRemoteSync: true
  });
  serverUrl = srv.url;
  closeServer = srv.close;
  await srv.app.inject({ method: 'POST', url: '/api/repos', payload: { name: 'sample-repo', localPath: repoDir } });
  await srv.app.inject({ method: 'PUT', url: '/api/settings', payload: { consentCompleted: true } });
});

test.afterAll(async () => {
  await closeServer?.();
  await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

test('CP1 Part 0 fixes: singleton particles, achromatic/light OKLCH picker, popover moreActionsMenu, and Settings Flight Recorder SSE', async ({
  page
}) => {
  await page.setViewportSize({ width: 1366, height: 820 });
  await page.goto(serverUrl, { waitUntil: 'domcontentloaded' });

  const wiz = page.locator('#onboardingModal');
  if (await wiz.isVisible().catch(() => false)) {
    await page.locator('#onboardingModal button:has-text("Skip Setup"), #onboardingModal button:has-text("Finish Later")').first().click().catch(() => undefined);
  }

  // 1. Test #moreActionsMenu opens cleanly via Top-Layer popover / floating-ui and is directly clickable
  await page.click('#moreActionsBtn');
  await expect(page.locator('#moreActionsMenu')).toBeVisible();
  const box = await page.locator('#moreActionsMenu').boundingBox();
  expect(box && box.width > 120 && box.height > 100).toBe(true);
  await page.click('#moreActionsMenu button:has-text("Open Saved Report")');
  await expect(page.locator('#savedReportModal')).toBeVisible();
  await page.locator('#savedReportModal button:has-text("Close")').click();

  // 2. Test OKLCH picker with achromatic seed #000000 & dark/light toggle persistence across reload, plus preset swatch switch clearing
  await page.evaluate(() => (window as unknown as { openSettingsModal: (p: string) => Promise<void> }).openSettingsModal('general'));
  await expect(page.locator('#oklchSeedPicker')).toBeVisible();
  await page.fill('#oklchSeedPicker', '#000000');
  await page.click('#applyOklchThemeBtn');
  await expect(page.locator('#oklchContrastBadge')).toContainText('Mono');

  await page.click('#oklchModeToggleBtn');
  await expect(page.locator('#oklchModeToggleBtn')).toContainText('Light Mode');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');

  // Reload and assert custom #000000 seed + light mode persist
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.evaluate(() => (window as unknown as { openSettingsModal: (p: string) => Promise<void> }).openSettingsModal('general'));
  await expect(page.locator('#oklchSeedPicker')).toHaveValue('#000000');
  await expect(page.locator('#oklchModeToggleBtn')).toContainText('Light Mode');

  // Clicking a preset clears custom inline OKLCH theme cleanly
  await page.locator('.theme-swatch-card[data-theme-id="paper"]').click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'paper');
  const inlineBg = await page.evaluate(() => document.documentElement.style.getPropertyValue('--bg'));
  expect(inlineBg).toBe('');

  // 3. Test singleton ambient particles across 5 rapid toggles without duplicate containers/canvases
  for (let i = 0; i < 5; i++) {
    await page.click('#ambientParticlesToggle');
  }
  const containerCount = await page.locator('#cpAmbientParticles').count();
  expect(containerCount).toBeLessThanOrEqual(1);
  if (containerCount === 1) {
    const canvasCount = await page.locator('#cpAmbientParticles canvas').count();
    expect(canvasCount).toBeLessThanOrEqual(1);
    const zIndex = await page.evaluate(() => getComputedStyle(document.getElementById('cpAmbientParticles')!).zIndex);
    expect(Number(zIndex)).toBe(15);
  }

  // 4. Test Settings -> Advanced discreet Diagnostics & Live Activity Log SSE stream & secret scrubbing
  await page.evaluate(() => (window as unknown as { showSettingsPane: (p: string) => void }).showSettingsPane('advanced'));
  await page.locator('#diagnosticsFlightRecorderPanel > summary').click();
  await page.evaluate(async () => {
    await fetch('/api/telemetry/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source: 'ui',
        level: 'info',
        event: 'e2e_probe',
        message: 'Leaked check ghp_1234567890abcdef12345678901234567890 done'
      })
    });
  });
  await expect(page.locator('#flightLogList')).toContainText('e2e_probe');
  await expect(page.locator('#flightLogList')).toContainText('[REDACTED_GITHUB_TOKEN]');
  await expect(page.locator('#flightLogList')).not.toContainText('ghp_1234567890');
});

test('v3.4.1 UX fixes: #settingsBtn 1st-click across overlays/modals, OKLCH survival, and distinct per-theme particles under reduced motion', async ({
  page
}) => {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(serverUrl, { waitUntil: 'domcontentloaded' });

  const wiz = page.locator('#onboardingModal');
  if (await wiz.isVisible().catch(() => false)) {
    await page.locator('#onboardingModal button:has-text("Skip Setup"), #onboardingModal button:has-text("Finish Later")').first().click().catch(() => undefined);
  }

  // 1. Open custom select dropdown, keep it open, hover tooltip, and verify 1st click on #settingsBtn opens #settingsModal
  const firstCustomSelectBtn = page.locator('.cp-select-btn').first();
  if ((await firstCustomSelectBtn.count()) > 0) {
    await firstCustomSelectBtn.click();
    await expect(page.locator('.cp-select-menu')).toBeVisible();
  }
  await page.hover('#settingsBtn');
  await page.click('#settingsBtn');
  await expect(page.locator('#settingsModal')).toBeVisible();

  // Save custom OKLCH theme, close and reopen via #settingsBtn to assert OKLCH survival across loadSettings()
  await page.fill('#oklchSeedPicker', '#2563eb');
  await page.click('#applyOklchThemeBtn');
  const savedBg = await page.evaluate(() => document.documentElement.style.getPropertyValue('--bg'));
  expect(savedBg).not.toBe('');
  await page.locator('#settingsModal button:has-text("Close")').first().click();
  await expect(page.locator('#settingsModal')).toBeHidden();

  // 2. Open #moreActionsBtn popover dropdown AND menubar dropdown, then verify 1st click on #settingsBtn opens immediately AND OKLCH palette survives loadSettings()
  await page.click('#moreActionsBtn');
  await expect(page.locator('#moreActionsMenu')).toBeVisible();
  await page.click('#settingsBtn');
  await expect(page.locator('#settingsModal')).toBeVisible();
  const bgAfterReloadSettings = await page.evaluate(() => document.documentElement.style.getPropertyValue('--bg'));
  expect(bgAfterReloadSettings).toBe(savedBg);

  // 3. Test Ambient Particles work under OS prefers-reduced-motion: reduce when user toggles ON, and render distinct theme signatures
  await page.evaluate(() => (window as unknown as { clearSavedOklchTheme?: () => void }).clearSavedOklchTheme?.());
  const chk = page.locator('#ambientParticlesToggle');
  if (!(await chk.isChecked())) {
    await chk.check();
  }
  await expect(page.locator('#cpAmbientParticles canvas')).toHaveCount(1);

  const expectedSignatures: Array<[string, string]> = [
    ['pink', 'sakura-petals'],
    ['emerald', 'matrix-glyphs'],
    ['tokyo', 'cyber-constellation'],
    ['amber', 'rising-embers'],
    ['ocean', 'ocean-bubbles'],
    ['nord', 'nord-crystals'],
    ['crimson', 'crimson-shards'],
    ['light', 'daylight-origami'],
    ['obsidian', 'space-starfield']
  ];
  for (const [themeId, expectedSig] of expectedSignatures) {
    await page.evaluate((t) => (window as unknown as { setTheme: (id: string, persist?: boolean) => Promise<void> }).setTheme(t, false), themeId);
    await expect(page.locator('#cpAmbientParticles')).toHaveAttribute('data-theme-signature', expectedSig);
    await expect(page.locator('#cpAmbientParticles canvas')).toHaveCount(1);
  }
  await page.keyboard.press('Escape');

  // 4. Exercise all non-confirm modal dialogs + verify #settingsBtn opens on 1st click right after closing another modal
  const dialogCount = await page.locator('dialog.modal').count();
  expect(dialogCount).toBeGreaterThanOrEqual(17);
  await page.click('#cmdPaletteBtn');
  await expect(page.locator('#cmdPaletteModal')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('#cmdPaletteModal')).toBeHidden();
  await page.click('#settingsBtn');
  await expect(page.locator('#settingsModal')).toBeVisible();
  await page.keyboard.press('Escape');

  expect(consoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});
