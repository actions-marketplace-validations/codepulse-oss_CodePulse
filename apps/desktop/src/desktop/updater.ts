import path from 'node:path';
import { app, shell } from 'electron';
import { autoUpdater, CancellationToken } from 'electron-updater';
import { DesktopUpdaterManager } from '../updater.js';
import { releaseLocksForInstaller, shutdownWorkerGracefully } from './diagnostics.js';
import type { DesktopRuntimeState } from './state.js';
import { rebuildTrayMenu } from './tray.js';

export function setupDesktopUpdater(state: DesktopRuntimeState, userData: string): DesktopUpdaterManager {
  const pendingUpdaterCacheDir = process.env.LOCALAPPDATA
    ? path.join(process.env.LOCALAPPDATA, 'codepulse-updater', 'pending')
    : path.join(path.dirname(userData), 'codepulse-updater', 'pending');

  const manager = new DesktopUpdaterManager(
    app.getVersion(),
    autoUpdater,
    app.isPackaged,
    process.platform,
    undefined,
    {
      stateFilePath: path.join(userData, 'updater-state.json'),
      pendingCacheDir: pendingUpdaterCacheDir,
      createCancelToken: () => new CancellationToken(),
      onBeforeInstall: () => releaseLocksForInstaller(state),
      onOpenPath: async (filePath) => {
        if (process.platform === 'win32' && /\.exe$/i.test(filePath)) {
          try {
            const { spawn } = await import('node:child_process');
            const child = spawn(filePath, [], { detached: true, stdio: 'ignore', windowsHide: false });
            child.unref();
            return '';
          } catch {
            // Fall through to shell.openPath
          }
        }
        return await shell.openPath(filePath);
      },
      onQuitApp: async () => {
        state.isQuitting = true;
        await shutdownWorkerGracefully(state, 800);
        setTimeout(() => {
          app.quit();
          setTimeout(() => app.exit(0), 250).unref();
        }, 80).unref();
      }
    }
  );

  const autoTriggeredForVersion = new Set<string>();
  manager.subscribe((status) => {
    rebuildTrayMenu(state);
    state.workerProc?.postMessage({ type: 'update_status', status });
    state.workerProc?.postMessage({
      type: 'record_flight',
      level: status.status === 'error' ? 'error' : 'info',
      source: 'ipc',
      event: `updater_${status.status}`,
      message: `Updater ${status.status}${status.latestVersion ? ` (v${status.latestVersion})` : ''}${status.errorMessage ? `: ${status.errorMessage}` : ''}`
    });
    if (state.mainWindow && !state.mainWindow.isDestroyed()) {
      state.mainWindow.webContents.send('codepulse:update-status-changed', status);
    }
    const targetVer = status.latestVersion || '';
    if (
      state.desktopPrefs.autoDownloadUpdates &&
      status.status === 'available' &&
      targetVer &&
      !autoTriggeredForVersion.has(targetVer) &&
      !status.manualDownloadOnly &&
      !status.loopDetected &&
      !status.isPortable
    ) {
      autoTriggeredForVersion.add(targetVer);
      void manager.downloadUpdate({ explicitUserRetry: false });
    }
  });

  state.updaterManager = manager;
  return manager;
}
