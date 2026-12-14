import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import esbuild from 'esbuild';
import spawn from 'cross-spawn';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '../..');
const require = createRequire(import.meta.url);

test('Desktop bundle contains main.cjs, preload.cjs, icons, Cockpit UI, and Tree-sitter WASMs, and launches in Electron', async () => {
  await fs.access(path.join(desktopRoot, 'dist', 'main.cjs'));
  await fs.access(path.join(desktopRoot, 'dist', 'preload.cjs'));
  await fs.access(path.join(desktopRoot, 'build', 'icon.ico'));
  await fs.access(path.join(desktopRoot, 'resources', 'public', 'index.html'));
  await fs.access(path.join(desktopRoot, 'resources', 'wasm', 'tree-sitter.wasm'));
  await fs.access(path.join(desktopRoot, 'resources', 'PRIVACY.md'));
  await fs.access(path.join(desktopRoot, 'resources', 'TERMS.md'));
  await fs.access(path.join(desktopRoot, 'resources', 'mcp-stdio.cjs'));

  const desktopPkg = JSON.parse(await fs.readFile(path.join(desktopRoot, 'package.json'), 'utf8'));
  const electronExe = require('electron');
  const electronBin =
    typeof electronExe === 'string' && electronExe.trim()
      ? electronExe
      : path.resolve(
          desktopRoot,
          '../../node_modules/.bin',
          process.platform === 'win32' ? 'electron.cmd' : 'electron'
        );

  if (process.platform === 'win32' || process.env.DISPLAY) {
    const res = await new Promise((resolve, reject) => {
      const child = spawn(electronBin, ['.', '--smoke-test'], {
        cwd: desktopRoot,
        shell: false,
        windowsHide: true,
        env: { ...process.env, CODEPULSE_DESKTOP_SMOKE: '1', CODEPULSE_PORT: '0' },
        stdio: ['ignore', 'pipe', 'pipe']
      });
      const out = [];
      const err = [];
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        reject(new Error('Electron smoke test timed out'));
      }, 25_000);
      child.stdout?.on('data', (c) => out.push(c));
      child.stderr?.on('data', (c) => err.push(c));
      child.on('error', (e) => { clearTimeout(timer); reject(e); });
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({
          exitCode: code ?? 1,
          stdout: Buffer.concat(out).toString('utf8'),
          stderr: Buffer.concat(err).toString('utf8')
        });
      });
    });
    assert.equal(res.exitCode, 0, `Electron smoke test failed: ${res.stderr} ${res.stdout}`);
    assert.ok(res.stdout.includes('DESKTOP_SMOKE_OK'));
    assert.ok(res.stdout.includes(`v${desktopPkg.version}`));
  }
});

test('DesktopUpdaterManager state machine transitions cleanly and handles offline errors gracefully', async () => {
  // Compile updater.ts in-memory with esbuild so node:test imports it cleanly
  const built = await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'updater.ts')],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'esm'
  });
  const modUrl = `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`;
  const { DesktopUpdaterManager } = await import(modUrl);

  class FakeUpdater extends EventEmitter {
    autoDownload = true;
    autoInstallOnAppQuit = false;
    installed = false;
    async checkForUpdates() {
      this.emit('checking-for-update');
      this.emit('update-available', { version: '0.3.0', releaseNotes: 'New features' });
    }
    async downloadUpdate() {
      this.emit('download-progress', { percent: 55.4 });
      this.emit('update-downloaded', { version: '0.3.0' });
    }
    quitAndInstall() {
      this.installed = true;
    }
  }

  const fake = new FakeUpdater();
  const mgr = new DesktopUpdaterManager('0.2.0', fake, true);
  assert.equal(fake.autoDownload, false);
  assert.equal(mgr.getStatus().status, 'idle');

  const states = [];
  mgr.subscribe((s) => states.push(s.status));

  const checked = await mgr.checkForUpdates();
  assert.equal(checked.status, 'available');
  assert.equal(checked.latestVersion, '0.3.0');

  const dl = await mgr.downloadUpdate();
  assert.equal(dl.status, 'downloaded');
  assert.equal(dl.downloadPercent, 100);

  await mgr.installAndRestart();
  assert.equal(fake.installed, true);
  assert.ok(states.includes('checking'));
  assert.ok(states.includes('available'));
  assert.ok(states.includes('downloading'));
  assert.ok(states.includes('downloaded'));

  // Offline / 404 latest.yml graceful fallback on fresh idle manager
  const offlineFake = new FakeUpdater();
  const offlineMgr = new DesktopUpdaterManager('3.2.0', offlineFake, true, 'win32', async () => ({
    ok: false,
    json: async () => ({})
  }));
  offlineFake.emit('error', new Error('Cannot find latest.yml'));
  assert.equal(offlineMgr.getStatus().status, 'up-to-date');

  // Unsigned macOS graceful GitHub Releases fallback (manualDownloadOnly: true)
  const macMockFetch = async () => ({
    ok: true,
    json: async () => ({
      tag_name: 'v9.9.9',
      body: 'macOS release',
      html_url: 'https://github.com/codepulse-oss/CodePulse/releases/tag/v9.9.9'
    })
  });
  const macMgr = new DesktopUpdaterManager('3.2.0', null, true, 'darwin', macMockFetch);
  const macCheck = await macMgr.checkForUpdates();
  assert.equal(macCheck.status, 'available');
  assert.equal(macCheck.manualDownloadOnly, true);
  assert.equal(macCheck.latestVersion, '9.9.9');
  assert.ok(macCheck.releaseUrl.includes('v9.9.9'));
});

test('Windows NSIS installer.nsh uses nsDialogs checkbox page (no MessageBox or fragile IfSilent +7) and preserves user data by default', async () => {
  const nsh = await fs.readFile(path.join(desktopRoot, 'build', 'installer.nsh'), 'utf8');
  const yml = await fs.readFile(path.join(desktopRoot, 'electron-builder.yml'), 'utf8');

  assert.match(nsh, /nsDialogs\.nsh/);
  assert.match(nsh, /NSD_CreateCheckbox/);
  assert.match(nsh, /UninstPage\s+custom\s+un\.UserDataOptionsPage\s+un\.UserDataOptionsLeave/);
  assert.match(nsh, /SetShellVarContext\s+current/);
  assert.match(nsh, /IfSilent\s+done_userdata_cleanup/);
  assert.match(nsh, /\$DeleteUserData\s*==\s*\$\{BST_CHECKED\}/);
  assert.doesNotMatch(nsh, /MessageBox\s+MB_YESNO/);
  assert.doesNotMatch(nsh, /IfSilent\s+\+7/);

  assert.match(yml, /deleteAppDataOnUninstall:\s*false/);
});

async function readAllTsUnder(dirPath) {
  const entries = await fs.readdir(dirPath, { withFileTypes: true }).catch(() => []);
  const chunks = [];
  for (const e of entries) {
    const full = path.join(dirPath, e.name);
    if (e.isDirectory()) {
      chunks.push(await readAllTsUnder(full));
    } else if (e.isFile() && /\.tsx?$/i.test(e.name)) {
      chunks.push(await fs.readFile(full, 'utf8'));
    }
  }
  return chunks.join('\n');
}

async function readDesktopMainSources() {
  const mainTs = await fs.readFile(path.join(desktopRoot, 'src', 'main.ts'), 'utf8');
  const modular = await readAllTsUnder(path.join(desktopRoot, 'src', 'desktop'));
  return `${mainTs}\n${modular}`;
}

async function readUiMainSources() {
  const webUiRoot = path.resolve(desktopRoot, '../web/src/ui');
  const mainUi = await fs.readFile(path.join(webUiRoot, 'main.ts'), 'utf8');
  const views = await readAllTsUnder(path.join(webUiRoot, 'views'));
  return `${mainUi}\n${views}`;
}

test('Desktop registers codepulse:// deep-link protocol, JumpList/Dock actions, Tray status & offline Monaco bundle', async () => {
  const mainTs = await readDesktopMainSources();
  const preloadTs = await fs.readFile(path.join(desktopRoot, 'src', 'preload.ts'), 'utf8');

  assert.match(mainTs, /setAsDefaultProtocolClient\('codepulse'\)/);
  assert.match(mainTs, /setUserTasks\(/);
  assert.match(mainTs, /parseCodePulseDeepLink/);
  assert.match(preloadTs, /onDeepLink:/);

  const publicFiles = await fs.readdir(path.join(desktopRoot, 'resources', 'public', 'dist'));
  assert.ok(publicFiles.includes('app.bundle.js'));
  assert.ok(publicFiles.includes('monaco-diff.bundle.js'));
});

test('Desktop v3.2.0 defines full File/Edit/Scan/View/Window/Help menus, Open Saved Report IPC, 20 themes & OS completion notifications', async () => {
  const mainTs = await readDesktopMainSources();
  const preloadTs = await fs.readFile(path.join(desktopRoot, 'src', 'preload.ts'), 'utf8');
  const workerTs = await fs.readFile(path.join(desktopRoot, 'src', 'worker.ts'), 'utf8');

  assert.match(mainTs, /Menu\.setApplicationMenu/);
  assert.match(mainTs, /Open Saved Report/);
  assert.match(mainTs, /Sakura Pink/);
  assert.match(mainTs, /Blush Rose Light/);
  assert.match(mainTs, /codepulse:open-saved-report/);
  assert.match(mainTs, /job_notification/);
  assert.match(mainTs, /muteNotifications/);
  assert.match(preloadTs, /onMenuAction:/);
  assert.match(preloadTs, /onOpenReportFile:/);
  assert.match(preloadTs, /openSavedReportDialog:/);
  assert.match(workerTs, /job_notification/);
  assert.match(workerTs, /recentScans/);
});

test('Desktop v3.2.0 enforces Electron sandbox hardening, render-process-gone recovery & crash telemetry', async () => {
  const mainTs = await readDesktopMainSources();
  const workerTs = await fs.readFile(path.join(desktopRoot, 'src', 'worker.ts'), 'utf8');

  assert.match(mainTs, /contextIsolation:\s*true/);
  assert.match(mainTs, /nodeIntegration:\s*false/);
  assert.match(mainTs, /sandbox:\s*true/);
  assert.match(mainTs, /render-process-gone/);
  assert.match(mainTs, /uncaughtException/);
  assert.match(mainTs, /writeLocalCrashLogSync/);
  assert.match(workerTs, /report_crash/);
  assert.match(workerTs, /reportSanitizedCrash/);
});

test('Desktop menu actions have 100% parity with web Cockpit UI handlers and zero emojis in theme labels', async () => {
  const mainTs = await readDesktopMainSources();
  const mainUiTs = await readUiMainSources();

  assert.doesNotMatch(mainTs, /🌸|🌷/);
  assert.match(mainTs, /pendingMenuActions/);
  assert.match(mainTs, /help:spotlight-tour/);

  const actionMatches = [...mainTs.matchAll(/dispatch(?:MenuAction)?\((?:state,\s*)?'([^']+)'\)/g)].map((m) => m[1]);
  assert.ok(actionMatches.length >= 25, 'Expected comprehensive menu actions in desktop main/window modules');
  const PREFIXES = ['tab:', 'settings:', 'switch-theme:', 'switch-lang:', 'open-job:'];
  for (const act of actionMatches) {
    const matchedPrefix = PREFIXES.find((p) => act.startsWith(p));
    if (matchedPrefix) {
      assert.ok(
        mainUiTs.includes(`startsWith('${matchedPrefix}')`),
        `Desktop prefix handler "${matchedPrefix}" missing in apps/web/src/ui/`
      );
      continue;
    }
    assert.ok(
      mainUiTs.includes(`'${act}'`) || mainUiTs.includes(`"${act}"`),
      `Desktop menu action "${act}" is missing a corresponding handler in apps/web/src/ui/`
    );
  }
});

test('Desktop v3.2.2 prevents Windows updater re-download loops, detects Portable builds, releases locks before install & configures frameless chrome', async () => {
  const mainTs = await readDesktopMainSources();
  const preloadTs = await fs.readFile(path.join(desktopRoot, 'src', 'preload.ts'), 'utf8');

  assert.doesNotMatch(mainTs, /autoUpdater\.autoDownload\s*=\s*desktopPrefs/);
  assert.match(mainTs, /releaseLocksForInstaller/);
  assert.match(mainTs, /frame:\s*isMac\s*\?\s*true\s*:\s*false/);
  assert.match(mainTs, /window:toggle-maximize/);
  assert.match(mainTs, /codepulse:open-cached-installer/);
  assert.match(mainTs, /codepulse:trigger-role-action/);
  assert.match(preloadTs, /windowToggleMaximize:/);
  assert.match(preloadTs, /openCachedInstaller:/);

  const built = await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'updater.ts')],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'esm'
  });
  const modUrl = `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`;
  const { DesktopUpdaterManager } = await import(modUrl);

  const osTmp = (await import('node:os')).default.tmpdir();
  const stateDir = await fs.mkdtemp(path.join(osTmp, 'cp-updater-v325-'));
  const pendingDir = path.join(stateDir, 'pending');
  await fs.mkdir(pendingDir, { recursive: true });
  await fs.writeFile(path.join(pendingDir, 'temp-CodePulse-Setup-3.2.2-x64.exe'), 'partial', 'utf8');
  await fs.writeFile(path.join(pendingDir, 'current.blockmap'), 'stale-blockmap', 'utf8');
  const statePath = path.join(stateDir, 'updater-state.json');
  const fakeExe = path.join(stateDir, 'CodePulse-Setup-3.2.5.exe');
  await fs.writeFile(fakeExe, 'MZ', 'utf8');

  class LoopUpdater extends EventEmitter {
    autoDownload = true;
    autoInstallOnAppQuit = true;
    disableDifferentialDownload = false;
    checkCount = 0;
    downloadCount = 0;
    installCalls = [];
    async checkForUpdates() {
      this.checkCount++;
      this.emit('update-available', { version: '3.2.5', releaseNotes: 'Patch' });
    }
    async downloadUpdate() {
      this.downloadCount++;
      this.emit('update-downloaded', { version: '3.2.5', downloadedFile: fakeExe });
    }
    quitAndInstall(isSilent, isForceRunAfter) {
      this.installCalls.push({ isSilent, isForceRunAfter });
    }
  }

  let releasedLocks = false;
  const u1 = new LoopUpdater();
  const m1 = new DesktopUpdaterManager('3.2.4', u1, true, 'win32', undefined, {
    stateFilePath: statePath,
    pendingCacheDir: pendingDir,
    onBeforeInstall: () => {
      releasedLocks = true;
    }
  });
  assert.equal(u1.autoDownload, false);
  assert.equal(u1.disableDifferentialDownload, true, 'Must disable .blockmap differential downloads to prevent CDN range restarts');
  assert.equal((await fs.readdir(pendingDir)).length, 0, 'Startup cleans orphaned temp-* and current.blockmap files');
  await m1.checkForUpdates();
  await Promise.all([m1.downloadUpdate({ explicitUserRetry: true }), m1.downloadUpdate({ explicitUserRetry: true })]);
  assert.equal(u1.downloadCount, 1, 'Concurrent downloadUpdate calls must be idempotent');
  assert.equal(m1.getDownloadedInstallerPath(), fakeExe);
  await m1.installAndRestart();
  assert.equal(releasedLocks, true);
  assert.deepEqual(u1.installCalls, [{ isSilent: false, isForceRunAfter: true }]);

  // Simulate restart back into old version + second failed attempt -> loopDetected halts auto re-download
  await m1.installAndRestart();
  const u2 = new LoopUpdater();
  const m2 = new DesktopUpdaterManager('3.2.4', u2, true, 'win32', undefined, { stateFilePath: statePath });
  const checked2 = await m2.checkForUpdates();
  assert.equal(checked2.loopDetected, true);
  assert.equal(checked2.status, 'downloaded');
  await m2.downloadUpdate();
  assert.equal(u2.downloadCount, 0, 'Loop guard must halt re-downloading when installer failed repeatedly');

  // Verify checkForUpdates() during active downloading does NOT clobber state or re-check, and cancelDownload() works cleanly
  class HangingUpdater extends EventEmitter {
    autoDownload = true;
    autoInstallOnAppQuit = true;
    disableDifferentialDownload = false;
    checkCount = 0;
    resolveDownload = null;
    async checkForUpdates() {
      this.checkCount++;
      this.emit('update-available', { version: '3.2.6' });
    }
    downloadUpdate() {
      return new Promise((resolve) => {
        this.resolveDownload = resolve;
      });
    }
    quitAndInstall() {}
  }
  const hangU = new HangingUpdater();
  let tokenCancelled = false;
  const hangMgr = new DesktopUpdaterManager('3.2.4', hangU, true, 'win32', undefined, {
    pendingCacheDir: pendingDir,
    createCancelToken: () => ({
      cancelled: false,
      cancel() {
        tokenCancelled = true;
        this.cancelled = true;
      }
    })
  });
  await hangMgr.checkForUpdates();
  const dlPromise = hangMgr.downloadUpdate({ explicitUserRetry: true });
  const midCheck = await hangMgr.checkForUpdates();
  assert.equal(midCheck.status, 'downloading');
  assert.equal(hangU.checkCount, 1, 'checkForUpdates while downloading must not re-invoke updater.checkForUpdates');
  const cancelledState = await hangMgr.cancelDownload();
  assert.equal(tokenCancelled, true);
  assert.equal(cancelledState.status, 'available');
  hangU.resolveDownload?.();
  await dlPromise;

  // Verify 404 latest.yml fallback during release asset upload inspects GITHUB_RELEASES_API instead of false up-to-date
  class MissingLatestYmlUpdater extends EventEmitter {
    autoDownload = true;
    autoInstallOnAppQuit = true;
    disableDifferentialDownload = false;
    async checkForUpdates() {
      throw new Error('Cannot find latest.yml in the latest release artifacts: HttpError: 404');
    }
    async downloadUpdate() {}
    quitAndInstall() {}
  }
  const fallbackMgr = new DesktopUpdaterManager(
    '3.2.4',
    new MissingLatestYmlUpdater(),
    true,
    'win32',
    async () => ({
      ok: true,
      json: async () => ({
        tag_name: 'v3.3.0',
        body: 'Uploading',
        html_url: 'https://github.com/codepulse-oss/CodePulse/releases/tag/v3.3.0',
        assets: [{ name: 'CodePulse-Setup-3.3.0-x64.exe', browser_download_url: 'https://github.com/codepulse-oss/CodePulse/releases/download/v3.3.0/CodePulse-Setup-3.3.0-x64.exe' }]
      })
    })
  );
  const fallbackRes = await fallbackMgr.checkForUpdates();
  assert.equal(fallbackRes.status, 'available');
  assert.equal(fallbackRes.latestVersion, '3.3.0');
  assert.equal(fallbackRes.manualDownloadOnly, true);
  assert.match(String(fallbackRes.releaseUrl), /CodePulse-Setup-3\.3\.0-x64\.exe/);

  // Windows Portable executable must set isPortable + manualDownloadOnly
  const portableMgr = new DesktopUpdaterManager(
    '3.2.4',
    null,
    true,
    'win32',
    async () => ({
      ok: true,
      json: async () => ({
        tag_name: 'v3.2.5',
        body: 'Release',
        html_url: 'https://github.com/codepulse-oss/CodePulse/releases/tag/v3.2.5'
      })
    }),
    { env: { PORTABLE_EXECUTABLE_DIR: 'C:\\Portable' } }
  );
  const portableRes = await portableMgr.checkForUpdates();
  assert.equal(portableRes.isPortable, true);
  assert.equal(portableRes.manualDownloadOnly, true);

  // Download speed / bytes metadata & clean onQuitApp release on installAndRestart
  let quitCalled = false;
  let beforeInstallCalled = false;
  const speedFake = new LoopUpdater();
  const speedMgr = new DesktopUpdaterManager('3.3.0', speedFake, true, 'win32', undefined, {
    stateFilePath: path.join(stateDir, 'speed-state.json'),
    onBeforeInstall: () => {
      beforeInstallCalled = true;
    },
    onQuitApp: () => {
      quitCalled = true;
    }
  });
  speedFake.emit('download-progress', { percent: 42, bytesPerSecond: 3_500_000, transferred: 20_000_000, total: 48_000_000 });
  assert.equal(speedMgr.getStatus().downloadPercent, 42);
  assert.equal(speedMgr.getStatus().downloadSpeedBps, 3_500_000);
  assert.equal(speedMgr.getStatus().transferredBytes, 20_000_000);
  assert.equal(speedMgr.getStatus().totalBytes, 48_000_000);
  speedFake.emit('update-downloaded', { version: '3.3.0', downloadedFile: fakeExe });
  await speedMgr.installAndRestart();
  assert.equal(beforeInstallCalled, true);
  assert.equal(quitCalled, true);

  // Unsigned Windows fallback with SHA256SUMS verification & HTML releaseNotes stripping
  const ebYml = await fs.readFile(path.join(desktopRoot, 'electron-builder.yml'), 'utf8');
  assert.doesNotMatch(ebYml, /publisherName:\s*\n\s*-\s*"CodePulse OSS"/, 'Must not require Authenticode publisherName on unsigned OSS Windows builds');

  const fakeInstallerBytes = Buffer.from('MZ-fake-nsis-installer-payload-v3.3.1', 'utf8');
  const expectedHash = crypto.createHash('sha256').update(fakeInstallerBytes).digest('hex');
  class UnsignedFailUpdater extends LoopUpdater {
    async downloadUpdate() {
      this.emit('error', new Error('New version 3.3.1 is not signed by the application owner: CodePulse OSS'));
      throw new Error('New version 3.3.1 is not signed by the application owner: CodePulse OSS');
    }
  }
  const unsignedUpdater = new UnsignedFailUpdater();
  let openedInstaller = '';
  let unsignedQuit = false;
  const fallbackCacheDir = path.join(stateDir, 'unsigned-cache');
  const unsignedMgr = new DesktopUpdaterManager(
    '3.3.0',
    unsignedUpdater,
    true,
    'win32',
    async (url) => {
      if (String(url).endsWith('SHA256SUMS.txt')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({}),
          text: async () => `${expectedHash}  CodePulse-Setup-3.3.1-x64.exe\n`
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => String(fakeInstallerBytes.length) },
        json: async () => ({}),
        arrayBuffer: async () => fakeInstallerBytes.buffer.slice(fakeInstallerBytes.byteOffset, fakeInstallerBytes.byteOffset + fakeInstallerBytes.byteLength)
      };
    },
    {
      stateFilePath: path.join(stateDir, 'unsigned-state.json'),
      pendingCacheDir: fallbackCacheDir,
      onOpenPath: async (p) => {
        openedInstaller = p;
      },
      onQuitApp: () => {
        unsignedQuit = true;
      }
    }
  );
  unsignedUpdater.emit('update-available', {
    version: '3.3.1',
    releaseNotes: '<p><strong>Highlights</strong></p><ul><li>Faster Semantic Engine</li></ul>'
  });
  assert.equal(unsignedMgr.getStatus().releaseNotes?.includes('<p>'), false, 'HTML tags stripped from releaseNotes');
  assert.match(String(unsignedMgr.getStatus().releaseNotes), /Highlights/);

  const dlRes = await unsignedMgr.downloadUpdate();
  assert.equal(dlRes.status, 'downloaded');
  assert.equal(dlRes.downloadPercent, 100);
  assert.ok(dlRes.downloadedFilePath && dlRes.downloadedFilePath.endsWith('CodePulse-Setup-3.3.1-x64.exe'));

  await unsignedMgr.installAndRestart();
  assert.equal(openedInstaller, dlRes.downloadedFilePath);
  assert.equal(unsignedQuit, true);

  await fs.rm(stateDir, { recursive: true, force: true });
});

test('Desktop worker lifecycle handles single-instance lock retries & stale engine-worker.pid cleanup', async () => {
  const built = await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'worker-lifecycle.ts')],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'esm'
  });
  const modUrl = `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`;
  const {
    acquireSingleInstanceLockWithRetry,
    cleanupStaleEngineWorkerPid,
    formatWorkerPidPayload,
    parseWorkerPidFile
  } = await import(modUrl);

  // 1. Single-instance lock retries transiently then succeeds without waiting unnecessary time
  let calls = 0;
  const acquired = acquireSingleInstanceLockWithRetry(
    () => {
      calls++;
      return calls >= 3;
    },
    { maxAttempts: 5, retryDelayMs: 10, sleepSyncFn: () => undefined }
  );
  assert.equal(acquired, true);
  assert.equal(calls, 3);

  const denied = acquireSingleInstanceLockWithRetry(() => false, {
    maxAttempts: 4,
    retryDelayMs: 10,
    sleepSyncFn: () => undefined
  });
  assert.equal(denied, false);

  // 2. PID JSON serialization & fallback taskkill cleanup when SIGTERM does not exit quickly
  const payload = formatWorkerPidPayload(424242, 1700000000000);
  assert.deepEqual(parseWorkerPidFile(payload), { pid: 424242, startedAt: 1700000000000 });
  assert.deepEqual(parseWorkerPidFile('98765'), { pid: 98765 });

  const tmpDir = await fs.mkdtemp(path.join(desktopRoot, 'dist-w4-pid-'));
  try {
    const pidFile = path.join(tmpDir, 'engine-worker.pid');
    await fs.writeFile(pidFile, formatWorkerPidPayload(999999), 'utf8');

    const execCalls = [];
    const signals = [];
    const res = cleanupStaleEngineWorkerPid(pidFile, {
      currentPid: 1111,
      timeoutMs: 40,
      pollIntervalMs: 20,
      platform: 'win32',
      sleepSyncFn: () => undefined,
      killFn: ((pid, sig) => {
        signals.push({ pid, sig });
        return true;
      }),
      execFileSyncFn: ((file, args) => {
        execCalls.push({ file, args });
        return Buffer.alloc(0);
      })
    });
    assert.equal(res.found, true);
    assert.equal(res.killed, true);
    assert.equal(res.usedForceKill, true);
    assert.equal(execCalls.length, 1);
    assert.equal(execCalls[0].file, 'taskkill');
    assert.deepEqual(execCalls[0].args, ['/PID', '999999', '/T', '/F']);
    await assert.rejects(fs.access(pidFile));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
