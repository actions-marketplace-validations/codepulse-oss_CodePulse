import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app, dialog, Notification, utilityProcess } from 'electron';
import { writeLocalCrashLogSync } from '@codepulse-oss/core';
import {
  acquireSingleInstanceLockWithRetry,
  cleanupStaleEngineWorkerPid,
  formatWorkerPidPayload
} from './worker-lifecycle.js';
import {
  createDesktopState,
  loadDesktopPrefs,
  loadEncryptedVault,
  loadUserEnvFile,
  MAX_WORKER_RESPAWN_ATTEMPTS,
  resolveResourcesRoot,
  type DesktopRuntimeState
} from './desktop/state.js';
import {
  installGlobalCrashHandlers,
  removeWorkerPidFile,
  resolveWorkerShutdownWaiters
} from './desktop/diagnostics.js';
import { registerDesktopIpcHandlers } from './desktop/ipc-handlers.js';
import { ensureTrayInitialized, rebuildTrayMenu } from './desktop/tray.js';
import { setupDesktopUpdater } from './desktop/updater.js';
import {
  buildApplicationMenu,
  createMainWindow,
  flushPendingMenuActions,
  handleDeepLink,
  registerDesktopPlatformQuickActions
} from './desktop/window.js';

const state: DesktopRuntimeState = createDesktopState();

async function boot(): Promise<void> {
  const smokeTest = process.argv.includes('--smoke-test') || process.env.CODEPULSE_DESKTOP_SMOKE === '1';
  const userData = smokeTest
    ? fs.mkdtempSync(path.join(os.tmpdir(), 'codepulse-smoke-'))
    : app.getPath('userData');
  fs.mkdirSync(userData, { recursive: true });
  const envPath = path.join(userData, '.env');
  const vaultPath = path.join(userData, 'secrets.enc.json');
  const prefsPath = path.join(userData, 'desktop-prefs.json');

  loadEncryptedVault(vaultPath);
  loadUserEnvFile(envPath);
  state.desktopPrefs = loadDesktopPrefs(prefsPath);
  state.workerPidFilePath = path.join(userData, 'engine-worker.pid');
  if (!smokeTest) {
    cleanupStaleEngineWorkerPid(state.workerPidFilePath);
  }

  const resourcesRoot = resolveResourcesRoot(__dirname);
  const publicDir = path.join(resourcesRoot, 'public');
  const wasmDir = path.join(resourcesRoot, 'wasm');

  const updaterManager = setupDesktopUpdater(state, userData);
  registerDesktopIpcHandlers(state, { prefsPath, vaultPath });

  const workerPath = path.join(__dirname, 'worker.cjs');
  const spawnEngineWorker = (): void => {
    state.workerReady = false;
    state.workerShutdownDone = false;
    const child = utilityProcess.fork(workerPath, [], {
      env: { ...process.env } as Record<string, string>,
      execArgv: ['--liftoff-only'],
      serviceName: 'CodePulse Engine Worker'
    });
    state.workerProc = child;
    if (state.workerPidFilePath && child.pid) {
      try {
        fs.writeFileSync(state.workerPidFilePath, formatWorkerPidPayload(child.pid), 'utf8');
      } catch {
        // Optional PID tracking
      }
    }

    child.on('exit', (code) => {
      if (state.workerProc === child) {
        state.workerProc = null;
      }
      removeWorkerPidFile(state);
      resolveWorkerShutdownWaiters(state);

      if (state.isQuitting || smokeTest || state.workerShutdownDone) return;

      const wasReady = state.workerReady;
      state.workerReady = false;
      if (wasReady && state.workerLastReadyAt > 0 && Date.now() - state.workerLastReadyAt > 60_000) {
        state.workerRespawnAttempts = 0;
      }

      if (wasReady) {
        writeLocalCrashLogSync({
          component: 'desktop-worker',
          error: new Error(`Engine worker exited unexpectedly with code ${code}`)
        });
        if (state.workerRespawnAttempts < MAX_WORKER_RESPAWN_ATTEMPTS) {
          state.workerRespawnAttempts++;
          if (state.mainWindow && !state.mainWindow.isDestroyed()) {
            state.mainWindow.webContents.send('codepulse:worker-crashed', {
              code,
              attempt: state.workerRespawnAttempts,
              maxAttempts: MAX_WORKER_RESPAWN_ATTEMPTS
            });
          }
          setTimeout(() => {
            if (!state.isQuitting) spawnEngineWorker();
          }, 600).unref();
        } else {
          if (state.mainWindow && !state.mainWindow.isDestroyed()) {
            state.mainWindow.webContents.send('codepulse:worker-crashed', {
              code,
              attempt: state.workerRespawnAttempts,
              maxAttempts: MAX_WORKER_RESPAWN_ATTEMPTS,
              exhausted: true
            });
          }
          const btnOpts = {
            type: 'error' as const,
            buttons: ['Restart Engine', 'Quit'],
            defaultId: 0,
            cancelId: 1,
            title: 'CodePulse Engine Stopped',
            message: `CodePulse Engine Worker exited unexpectedly (code ${code}).`,
            detail: `Automatic restart failed after ${MAX_WORKER_RESPAWN_ATTEMPTS} attempts.`
          };
          const showPrompt =
            state.mainWindow && !state.mainWindow.isDestroyed()
              ? dialog.showMessageBox(state.mainWindow, btnOpts)
              : dialog.showMessageBox(btnOpts);
          void showPrompt.then((choice) => {
            if (choice.response === 0 && !state.isQuitting) {
              state.workerRespawnAttempts = 0;
              spawnEngineWorker();
            } else {
              state.isQuitting = true;
              app.quit();
            }
          });
        }
      }
    });

    child.on('message', (rawMsg) => {
      const msg = rawMsg as {
        type: string;
        url?: string;
        version?: string;
        message?: string;
        active?: number;
        pending?: number;
        concurrency?: number;
        recentScans?: Array<{ id: string; label: string }>;
        jobId?: string;
        repoName?: string;
        mode?: string;
        status?: string;
        verdict?: string;
        reqId?: string;
        action?: string;
        payload?: unknown;
      };

      if (msg.type === 'queue_stats') {
        state.queueStats = {
          active: msg.active ?? 0,
          pending: msg.pending ?? 0,
          concurrency: msg.concurrency ?? 4
        };
        if (Array.isArray(msg.recentScans)) {
          state.recentScanEntries = msg.recentScans;
          if (state.mainWindow && !state.mainWindow.isDestroyed()) buildApplicationMenu(state);
        }
        rebuildTrayMenu(state);
        return;
      }

      if (msg.type === 'job_notification') {
        if (msg.jobId && state.notifiedDoneJobIds.has(msg.jobId)) return;
        if (msg.jobId) state.notifiedDoneJobIds.add(msg.jobId);
        if (!state.desktopPrefs.muteNotifications && Notification.isSupported()) {
          const doneStatus = msg.status === 'failed' ? 'failed' : 'completed';
          const note = new Notification({
            title: `CodePulse ${doneStatus}: ${msg.repoName || 'Repository'}`,
            body: `${msg.mode || 'scan'}${msg.verdict ? ` · Verdict: ${msg.verdict}` : ''}`
          });
          note.on('click', () => {
            if (state.mainWindow && !state.mainWindow.isDestroyed()) {
              if (state.mainWindow.isMinimized()) state.mainWindow.restore();
              state.mainWindow.show();
              state.mainWindow.focus();
              if (msg.jobId) state.mainWindow.webContents.send('codepulse:menu-action', `open-job:${msg.jobId}`);
            }
          });
          note.show();
        }
        return;
      }

      if (msg.type === 'shutdown_complete') {
        state.workerShutdownDone = true;
        removeWorkerPidFile(state);
        resolveWorkerShutdownWaiters(state);
        if (!state.installerTeardownActive) {
          app.quit();
        }
        return;
      }

      if (msg.type === 'smoke_ok') {
        console.log(`DESKTOP_SMOKE_OK ${msg.url} v${msg.version}`);
        state.isQuitting = true;
        try {
          child.kill();
        } catch {
          // ignore
        }
        if (state.workerProc === child) state.workerProc = null;
        app.exit(0);
        return;
      }

      if (msg.type === 'boot_error') {
        dialog.showErrorBox('CodePulse Engine Error', msg.message || 'Unknown worker error');
        app.exit(1);
        return;
      }

      if (msg.type === 'ready' && msg.url) {
        state.workerReady = true;
        state.workerLastReadyAt = Date.now();
        if (!state.mainWindow || state.mainWindow.isDestroyed()) {
          state.mainWindow = createMainWindow(state, __dirname, msg.url);
          buildApplicationMenu(state);
          state.mainWindow.webContents.on('did-start-loading', () => {
            state.rendererReady = false;
          });
          state.mainWindow.webContents.on('did-finish-load', () => {
            state.rendererReady = true;
            flushPendingMenuActions(state);
            if (state.pendingDeepLinkUrl) {
              const pending = state.pendingDeepLinkUrl;
              state.pendingDeepLinkUrl = null;
              handleDeepLink(state, pending);
            }
          });
        } else {
          void state.mainWindow.loadURL(msg.url);
        }

        const trayCreated = !state.tray;
        ensureTrayInitialized(state, resourcesRoot);
        if (trayCreated && state.desktopPrefs.checkUpdatesOnStartup) {
          setTimeout(() => {
            void updaterManager.checkForUpdates();
          }, 3000);
        }
        return;
      }

      if (msg.type === 'rpc_request' && msg.reqId && msg.action) {
        const rpcFn = (state as DesktopRuntimeState & {
          handleWorkerRpcAction?: (m: { reqId?: string; action?: string; payload?: unknown }) => Promise<void>;
        }).handleWorkerRpcAction;
        if (rpcFn) void rpcFn(msg);
      }
    });

    child.postMessage({
      type: 'boot',
      envPath,
      dbPath: path.join(userData, 'codepulse.db'),
      publicDir,
      wasmDir: fs.existsSync(wasmDir) ? wasmDir : undefined,
      exportRoot: process.env.CODEPULSE_EXPORT_ROOT || path.join(userData, 'reports'),
      preferredPort: Number(process.env.CODEPULSE_PORT ?? 4310),
      appVersion: app.getVersion(),
      smokeTest,
      initialUpdateStatus: updaterManager.getStatus()
    });
  };

  spawnEngineWorker();
}

const isSmokeMode = process.argv.includes('--smoke-test') || process.env.CODEPULSE_DESKTOP_SMOKE === '1';
app.setName('CodePulse');
if (process.platform === 'win32') {
  app.setAppUserModelId('dev.codepulse.desktop');
}
if (isSmokeMode) {
  app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'codepulse-smoke-')));
} else {
  try {
    const bootPrefs = loadDesktopPrefs(path.join(app.getPath('userData'), 'desktop-prefs.json'));
    if (bootPrefs.hwAccel === false) {
      app.disableHardwareAcceleration();
    }
  } catch {
    // Ignore early pref read failures
  }
}
const initialDeepLink = process.argv.find((arg) => arg.startsWith('codepulse://'));
if (initialDeepLink) state.pendingDeepLinkUrl = initialDeepLink;

const gotLock = isSmokeMode
  ? true
  : acquireSingleInstanceLockWithRetry(() => app.requestSingleInstanceLock(), {
      maxAttempts: 6,
      retryDelayMs: 150
    });
if (!gotLock) {
  app.quit();
} else {
  if (!isSmokeMode) {
    try {
      app.setAsDefaultProtocolClient('codepulse');
    } catch {
      // Ignore protocol registration restriction
    }
  }

  app.on('open-url', (event, url) => {
    event.preventDefault();
    handleDeepLink(state, url);
  });

  app.on('second-instance', (_event, argv) => {
    const deepUrl = argv.find((arg) => arg.startsWith('codepulse://'));
    if (deepUrl) {
      handleDeepLink(state, deepUrl);
      return;
    }
    if (state.mainWindow) {
      if (state.mainWindow.isMinimized()) state.mainWindow.restore();
      state.mainWindow.show();
      state.mainWindow.focus();
    }
  });

  app.on('window-all-closed', () => {
    if (state.isQuitting || state.desktopPrefs.closeAction === 'quit') {
      app.quit();
    }
  });

  app.whenReady().then(() => {
    if (!isSmokeMode) registerDesktopPlatformQuickActions(state);
    void boot().catch((err) => {
      dialog.showErrorBox('CodePulse Startup Error', (err as Error).message);
      app.exit(1);
    });
  });

  app.on('before-quit', (event) => {
    state.isQuitting = true;
    if (state.workerProc && !state.workerShutdownDone) {
      event.preventDefault();
      try {
        state.workerProc.postMessage({ type: 'shutdown' });
      } catch {
        state.workerShutdownDone = true;
        app.quit();
        return;
      }
      setTimeout(() => {
        if (!state.workerShutdownDone) {
          state.workerShutdownDone = true;
          try {
            state.workerProc?.kill();
          } catch {
            // ignore kill error
          }
          app.quit();
        }
      }, 2500);
    }
  });

  installGlobalCrashHandlers(state);
}
