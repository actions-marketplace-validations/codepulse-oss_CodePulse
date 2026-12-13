import fs from 'node:fs';
import path from 'node:path';
import { app, dialog, Menu, nativeImage, shell, Tray } from 'electron';
import { saveDesktopPrefs, type DesktopRuntimeState } from './state.js';

export function ensureTrayInitialized(state: DesktopRuntimeState, resourcesRoot: string): void {
  if (state.tray) return;
  const iconPath = path.join(resourcesRoot, 'icon.png');
  const trayIcon = fs.existsSync(iconPath)
    ? nativeImage.createFromPath(iconPath).resize({ width: 16, height: 16 })
    : nativeImage.createEmpty();

  state.tray = new Tray(trayIcon);
  state.tray.on('double-click', () => {
    if (state.mainWindow) {
      state.mainWindow.show();
      state.mainWindow.focus();
    }
  });
  rebuildTrayMenu(state);
}

export function rebuildTrayMenu(state: DesktopRuntimeState): void {
  if (!state.tray) return;
  const { active, pending, concurrency } = state.queueStats;
  const updateState = state.updaterManager?.getStatus();

  const updateLabel =
    updateState?.status === 'available'
      ? `Update v${updateState.latestVersion ?? ''} Available`
      : updateState?.status === 'downloaded'
        ? `Install Update v${updateState.latestVersion ?? ''} & Restart`
        : 'Check for Updates';

  const menu = Menu.buildFromTemplate([
    {
      label: `CodePulse v${app.getVersion()} (${active}/${concurrency} running${pending > 0 ? `, ${pending} queued` : ''})`,
      enabled: false
    },
    { type: 'separator' },
    {
      label: 'Open CodePulse',
      click: () => {
        if (state.mainWindow) {
          state.mainWindow.show();
          state.mainWindow.focus();
        }
      }
    },
    {
      label: 'Scan Local Repository...',
      click: async () => {
        if (!state.workerProc) return;
        const picked = await dialog.showOpenDialog({
          title: 'Select Local Repository Folder to Scan',
          properties: ['openDirectory']
        });
        const folder = picked.filePaths[0];
        if (!folder) return;
        state.workerProc.postMessage({
          type: 'enqueue_scan',
          repoPath: folder,
          target: 'local_uncommitted',
          mode: 'debate'
        });
        if (state.mainWindow) {
          state.mainWindow.show();
          state.mainWindow.focus();
        }
      }
    },
    {
      label: updateLabel,
      click: async () => {
        if (!state.updaterManager) return;
        const st = state.updaterManager.getStatus();
        if (st.status === 'downloaded') {
          state.isQuitting = true;
          state.updaterManager.installAndRestart();
          return;
        }
        if (st.status === 'available' && st.manualDownloadOnly && st.releaseUrl) {
          void shell.openExternal(st.releaseUrl);
          return;
        }
        await state.updaterManager.checkForUpdates();
        if (state.mainWindow) {
          state.mainWindow.show();
          state.mainWindow.focus();
        }
      }
    },
    { type: 'separator' },
    {
      label: 'Auto-Launch on Windows Startup',
      type: 'checkbox',
      checked: state.desktopPrefs.openAtLogin,
      click: (item) => {
        state.desktopPrefs.openAtLogin = item.checked;
        app.setLoginItemSettings({ openAtLogin: item.checked });
        saveDesktopPrefs(path.join(app.getPath('userData'), 'desktop-prefs.json'), state.desktopPrefs);
      }
    },
    { type: 'separator' },
    {
      label: 'Quit',
      click: () => {
        state.isQuitting = true;
        app.quit();
      }
    }
  ]);

  state.tray.setContextMenu(menu);
  const updateAvail = state.updaterManager?.getStatus().status === 'available' ? ' | Update available' : '';
  const stateText =
    active > 0
      ? `Running ${active} job(s)${pending > 0 ? `, ${pending} queued` : ''}`
      : pending > 0
        ? `${pending} job(s) queued`
        : 'Idle';
  state.tray.setToolTip(`CodePulse v${app.getVersion()} — ${stateText} (${active}/${concurrency})${updateAvail}`);
}
