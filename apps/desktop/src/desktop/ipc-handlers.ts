import fs from 'node:fs';
import { app, BrowserWindow, dialog, ipcMain, Notification, shell } from 'electron';
import { getFlightRecorder, resolveCodePulsePaths } from '@codepulse-oss/core';
import type { DesktopPreferences } from '@codepulse-oss/web';
import { saveDesktopPrefs, saveEncryptedVault, type DesktopRuntimeState } from './state.js';
import { rebuildTrayMenu } from './tray.js';
import { flushPendingMenuActions, openSavedReportDialog } from './window.js';

export function registerDesktopIpcHandlers(
  state: DesktopRuntimeState,
  opts: { prefsPath: string; vaultPath: string }
): { pickLocalFolder: () => Promise<string | null> } {
  const pickLocalFolder = async (): Promise<string | null> => {
    const picked = await dialog.showOpenDialog((state.mainWindow ?? undefined) as unknown as BrowserWindow, {
      title: 'Select Local Repository Folder',
      properties: ['openDirectory']
    });
    return picked.filePaths[0] ?? null;
  };

  ipcMain.handle('codepulse:get-version', () => app.getVersion());
  ipcMain.handle('codepulse:pick-folder', pickLocalFolder);
  ipcMain.handle('codepulse:open-saved-report', () => openSavedReportDialog(state));
  ipcMain.handle('codepulse:update-status', () => state.updaterManager!.getStatus());
  ipcMain.handle('codepulse:update-check', () => state.updaterManager!.checkForUpdates());
  ipcMain.handle('codepulse:update-download', () => state.updaterManager!.downloadUpdate({ explicitUserRetry: true }));
  ipcMain.handle('codepulse:update-cancel', () => state.updaterManager!.cancelDownload());
  ipcMain.handle('codepulse:update-install', () => {
    state.isQuitting = true;
    state.updaterManager!.installAndRestart();
  });
  ipcMain.handle('codepulse:open-cached-installer', () => state.updaterManager!.openCachedInstaller());

  ipcMain.handle('window:minimize', () => {
    if (state.mainWindow && !state.mainWindow.isDestroyed()) state.mainWindow.minimize();
  });
  ipcMain.handle('window:toggle-maximize', () => {
    if (!state.mainWindow || state.mainWindow.isDestroyed()) return false;
    if (state.mainWindow.isMaximized()) {
      state.mainWindow.unmaximize();
    } else {
      state.mainWindow.maximize();
    }
    return state.mainWindow.isMaximized();
  });
  ipcMain.handle('window:is-maximized', () =>
    Boolean(state.mainWindow && !state.mainWindow.isDestroyed() && state.mainWindow.isMaximized())
  );
  ipcMain.handle('window:close', () => {
    if (state.mainWindow && !state.mainWindow.isDestroyed()) state.mainWindow.close();
  });

  ipcMain.handle('codepulse:trigger-role-action', async (_ev, role: string) => {
    const win = state.mainWindow;
    if (!win || win.isDestroyed()) return;
    switch (role) {
      case 'undo': win.webContents.undo(); break;
      case 'redo': win.webContents.redo(); break;
      case 'cut': win.webContents.cut(); break;
      case 'copy': win.webContents.copy(); break;
      case 'paste': win.webContents.paste(); break;
      case 'selectAll': win.webContents.selectAll(); break;
      case 'zoomIn': {
        const z = win.webContents.getZoomFactor();
        win.webContents.setZoomFactor(Math.min(1.5, z + 0.1));
        break;
      }
      case 'zoomOut': {
        const z = win.webContents.getZoomFactor();
        win.webContents.setZoomFactor(Math.max(0.75, z - 0.1));
        break;
      }
      case 'resetZoom': win.webContents.setZoomFactor(1); break;
      case 'togglefullscreen': win.setFullScreen(!win.isFullScreen()); break;
      case 'toggleDevTools':
        if (!app.isPackaged) win.webContents.toggleDevTools();
        break;
      case 'minimize': win.minimize(); break;
      case 'maximize':
        if (win.isMaximized()) win.unmaximize();
        else win.maximize();
        break;
      case 'hide': win.hide(); break;
      case 'reset-window':
        win.setSize(1400, 900);
        win.center();
        break;
      case 'reload': win.webContents.reload(); break;
      case 'quit':
        state.isQuitting = true;
        app.quit();
        break;
      case 'about':
        await dialog.showMessageBox(win, {
          type: 'info',
          title: 'About CodePulse',
          message: `CodePulse v${app.getVersion()}`,
          detail: 'Local-first AI Code Intelligence, Security, AST & SEO/GEO/Vitals Cockpit (AGPL-3.0-only).'
        });
        break;
      case 'open-saved-report': {
        const payload = await openSavedReportDialog(state).catch(() => null);
        if (payload && !win.isDestroyed()) {
          win.show();
          win.focus();
          win.webContents.send('codepulse:open-report-file', payload);
        }
        break;
      }
    }
  });

  ipcMain.handle('codepulse:open-external', async (_ev, targetUrl: string) => {
    if (typeof targetUrl === 'string' && /^https?:\/\//i.test(targetUrl)) {
      await shell.openExternal(targetUrl);
    }
  });
  ipcMain.on('codepulse:renderer-ready', () => {
    state.rendererReady = true;
    flushPendingMenuActions(state);
  });
  ipcMain.handle('codepulse:set-zoom-factor', (_ev, factor: number) => {
    if (state.mainWindow && !state.mainWindow.isDestroyed() && typeof factor === 'number' && Number.isFinite(factor)) {
      state.mainWindow.webContents.setZoomFactor(Math.max(0.75, Math.min(1.5, factor)));
    }
  });
  ipcMain.handle('codepulse:flash-frame', (_ev, flag: boolean) => {
    if (state.mainWindow && !state.mainWindow.isDestroyed() && !state.mainWindow.isFocused()) {
      state.mainWindow.flashFrame(Boolean(flag));
    }
  });
  ipcMain.handle('codepulse:show-notification', (_ev, title: string, body: string) => {
    if (state.desktopPrefs.muteNotifications || !Notification.isSupported()) return false;
    const note = new Notification({
      title: String(title || 'CodePulse').slice(0, 120),
      body: String(body || '').slice(0, 300)
    });
    note.on('click', () => {
      if (state.mainWindow && !state.mainWindow.isDestroyed()) {
        if (state.mainWindow.isMinimized()) state.mainWindow.restore();
        state.mainWindow.show();
        state.mainWindow.focus();
      }
    });
    note.show();
    return true;
  });

  ipcMain.handle('codepulse:get-desktop-prefs', () => state.desktopPrefs);
  ipcMain.handle('codepulse:set-desktop-prefs', (_ev, rawPatch: Partial<DesktopPreferences>) => {
    const patch = rawPatch && typeof rawPatch === 'object' ? rawPatch : {};
    state.desktopPrefs = {
      ...state.desktopPrefs,
      ...(patch.closeAction === 'tray' || patch.closeAction === 'quit' ? { closeAction: patch.closeAction } : {}),
      ...(patch.openAtLogin !== undefined ? { openAtLogin: Boolean(patch.openAtLogin) } : {}),
      ...(patch.checkUpdatesOnStartup !== undefined ? { checkUpdatesOnStartup: Boolean(patch.checkUpdatesOnStartup) } : {}),
      ...(patch.autoDownloadUpdates !== undefined ? { autoDownloadUpdates: Boolean(patch.autoDownloadUpdates) } : {}),
      ...(patch.muteNotifications !== undefined ? { muteNotifications: Boolean(patch.muteNotifications) } : {}),
      ...(patch.hwAccel !== undefined ? { hwAccel: Boolean(patch.hwAccel) } : {}),
      ...(typeof patch.theme === 'string' && patch.theme ? { theme: patch.theme } : {}),
      ...(typeof patch.language === 'string' && patch.language ? { language: patch.language } : {})
    };
    saveDesktopPrefs(opts.prefsPath, state.desktopPrefs);
    return state.desktopPrefs;
  });

  const handleWorkerRpcAction = async (msg: { reqId?: string; action?: string; payload?: unknown }): Promise<void> => {
    if (!msg.reqId || !msg.action) return;
    const reqId = msg.reqId;
    try {
      let result: unknown = null;
      switch (msg.action) {
        case 'save-secrets':
          result = saveEncryptedVault(opts.vaultPath, (msg.payload as Record<string, string>) || {});
          break;
        case 'pick-folder':
          result = await pickLocalFolder();
          break;
        case 'update-check':
          result = await state.updaterManager!.checkForUpdates();
          break;
        case 'update-download':
          result = await state.updaterManager!.downloadUpdate({ explicitUserRetry: true });
          break;
        case 'update-cancel':
          result = await state.updaterManager!.cancelDownload();
          break;
        case 'update-install':
          state.isQuitting = true;
          void state.updaterManager!.installAndRestart();
          result = true;
          break;
        case 'get-desktop-prefs':
          result = state.desktopPrefs;
          break;
        case 'set-desktop-prefs': {
          const patch = (msg.payload as Partial<DesktopPreferences>) || {};
          state.desktopPrefs = {
            closeAction: patch.closeAction ?? state.desktopPrefs.closeAction,
            openAtLogin: patch.openAtLogin !== undefined ? Boolean(patch.openAtLogin) : state.desktopPrefs.openAtLogin,
            checkUpdatesOnStartup:
              patch.checkUpdatesOnStartup !== undefined
                ? Boolean(patch.checkUpdatesOnStartup)
                : state.desktopPrefs.checkUpdatesOnStartup,
            autoDownloadUpdates:
              patch.autoDownloadUpdates !== undefined
                ? Boolean(patch.autoDownloadUpdates)
                : state.desktopPrefs.autoDownloadUpdates,
            muteNotifications:
              patch.muteNotifications !== undefined
                ? Boolean(patch.muteNotifications)
                : state.desktopPrefs.muteNotifications,
            hwAccel: patch.hwAccel !== undefined ? Boolean(patch.hwAccel) : state.desktopPrefs.hwAccel,
            ...(typeof patch.theme === 'string' && patch.theme
              ? { theme: patch.theme }
              : state.desktopPrefs.theme
                ? { theme: state.desktopPrefs.theme }
                : {}),
            ...(typeof patch.language === 'string' && patch.language
              ? { language: patch.language }
              : state.desktopPrefs.language
                ? { language: state.desktopPrefs.language }
                : {})
          };
          if (patch.openAtLogin !== undefined) {
            app.setLoginItemSettings({ openAtLogin: state.desktopPrefs.openAtLogin });
          }
          saveDesktopPrefs(opts.prefsPath, state.desktopPrefs);
          rebuildTrayMenu(state);
          result = state.desktopPrefs;
          break;
        }
        case 'export-pdf': {
          const pdfPayload = (msg.payload as { html?: string; suggestedFilename?: string }) || {};
          const saveOpts = {
            title: 'Export Executive Audit PDF',
            defaultPath: pdfPayload.suggestedFilename || 'codepulse-audit.pdf',
            filters: [{ name: 'PDF Document', extensions: ['pdf'] }]
          };
          const saveRes = state.mainWindow
            ? await dialog.showSaveDialog(state.mainWindow, saveOpts)
            : await dialog.showSaveDialog(saveOpts);
          if (saveRes.canceled || !saveRes.filePath) {
            result = { saved: false };
            break;
          }
          const printWin = new BrowserWindow({ show: false, webPreferences: { sandbox: true } });
          try {
            await printWin.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(pdfPayload.html || '')}`);
            const pdfBuffer = await printWin.webContents.printToPDF({
              printBackground: true,
              pageSize: 'A4',
              margins: { top: 0.4, bottom: 0.4, left: 0.4, right: 0.4 }
            });
            fs.writeFileSync(saveRes.filePath, pdfBuffer);
            result = { saved: true, path: saveRes.filePath };
          } finally {
            printWin.destroy();
          }
          break;
        }
        case 'open-logs-folder': {
          const logDir = getFlightRecorder().getLogDir() || resolveCodePulsePaths().logs;
          fs.mkdirSync(logDir, { recursive: true });
          const openErr = await shell.openPath(logDir);
          result = openErr === '';
          break;
        }
      }
      state.workerProc?.postMessage({ type: 'rpc_response', reqId, result });
    } catch (err) {
      state.workerProc?.postMessage({ type: 'rpc_response', reqId, error: (err as Error).message });
    }
  };

  ipcMain.on('codepulse:worker-rpc-internal', (_ev, msg) => {
    void handleWorkerRpcAction(msg as { reqId?: string; action?: string; payload?: unknown });
  });

  // Expose cleanly via closure for worker message dispatch
  (state as DesktopRuntimeState & { handleWorkerRpcAction?: typeof handleWorkerRpcAction }).handleWorkerRpcAction =
    handleWorkerRpcAction;

  return { pickLocalFolder };
}
