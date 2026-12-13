import fs from 'node:fs';
import path from 'node:path';
import {
  app,
  BrowserWindow,
  Menu,
  dialog,
  screen,
  shell,
  type MenuItemConstructorOptions
} from 'electron';
import { writeLocalCrashLogSync } from '@codepulse-oss/core';
import { DESKTOP_THEMES_MENU, resolveResourcesRoot, type DesktopRuntimeState } from './state.js';

export interface ParsedDeepLink {
  action: 'open' | 'scan' | 'settings' | 'sync-prs';
  repo?: string;
  file?: string;
  line?: number;
  mode?: string;
}

export function flushPendingMenuActions(state: DesktopRuntimeState): void {
  if (!state.rendererReady || !state.mainWindow || state.mainWindow.isDestroyed()) return;
  while (state.pendingMenuActions.length > 0) {
    const nextAction = state.pendingMenuActions.shift()!;
    state.mainWindow.webContents.send('codepulse:menu-action', nextAction);
  }
}

export function dispatchMenuAction(state: DesktopRuntimeState, action: string): void {
  if (state.mainWindow && !state.mainWindow.isDestroyed()) {
    if (state.mainWindow.isMinimized()) state.mainWindow.restore();
    state.mainWindow.show();
    state.mainWindow.focus();
    if (!state.rendererReady) {
      state.pendingMenuActions.push(action);
      return;
    }
    state.mainWindow.webContents.send('codepulse:menu-action', action);
  } else {
    state.pendingMenuActions.push(action);
  }
}

export async function openSavedReportDialog(
  state: DesktopRuntimeState
): Promise<{ filename: string; content: string; isPdf?: boolean; filePath?: string } | null> {
  const res = await dialog.showOpenDialog((state.mainWindow ?? undefined) as unknown as BrowserWindow, {
    title: 'Open Saved Report or Security Artifact',
    filters: [
      { name: 'Reports & Artifacts', extensions: ['md', 'html', 'sarif', 'json', 'pdf'] },
      { name: 'All Files', extensions: ['*'] }
    ],
    properties: ['openFile']
  });
  const filePath = res.filePaths[0];
  if (!filePath) return null;
  const filename = path.basename(filePath);
  if (/\.pdf$/i.test(filename)) {
    void shell.openPath(filePath);
    return { filename, content: `Opened external PDF: ${filePath}`, isPdf: true, filePath };
  }
  const content = fs.readFileSync(filePath, 'utf8');
  return { filename, content, filePath };
}

export function parseCodePulseDeepLink(rawUrl: string): ParsedDeepLink | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'codepulse:') return null;
    const action = (u.hostname || u.pathname.replace(/^\/+/, '') || 'open').toLowerCase();
    if (action !== 'open' && action !== 'scan' && action !== 'settings' && action !== 'sync-prs') {
      return null;
    }
    const lineNum = Number(u.searchParams.get('line') ?? '0');
    return {
      action,
      ...(u.searchParams.get('repo') ? { repo: u.searchParams.get('repo')! } : {}),
      ...(u.searchParams.get('file') ? { file: u.searchParams.get('file')! } : {}),
      ...(Number.isFinite(lineNum) && lineNum > 0 ? { line: lineNum } : {}),
      ...(u.searchParams.get('mode') ? { mode: u.searchParams.get('mode')! } : {})
    };
  } catch {
    return null;
  }
}

export function handleDeepLink(state: DesktopRuntimeState, rawUrl: string): void {
  const parsed = parseCodePulseDeepLink(rawUrl);
  if (!parsed) return;
  if (state.mainWindow && !state.mainWindow.isDestroyed()) {
    if (state.mainWindow.isMinimized()) state.mainWindow.restore();
    state.mainWindow.show();
    state.mainWindow.focus();
    state.mainWindow.webContents.send('codepulse:deep-link', parsed);
  } else {
    state.pendingDeepLinkUrl = rawUrl;
  }
  if (parsed.action === 'scan' && parsed.repo && state.workerProc) {
    state.workerProc.postMessage({
      type: 'enqueue_scan',
      repoPath: parsed.repo,
      target: 'main_full',
      mode: parsed.mode || 'comprehensive'
    });
  }
}

export function registerDesktopPlatformQuickActions(state: DesktopRuntimeState): void {
  if (process.platform === 'win32') {
    try {
      app.setUserTasks([
        {
          program: process.execPath,
          arguments: 'codepulse://scan?mode=comprehensive',
          iconPath: process.execPath,
          iconIndex: 0,
          title: 'Run Comprehensive Audit',
          description: 'Launch full AST, SAST, IaC & Dead-Code audit'
        },
        {
          program: process.execPath,
          arguments: 'codepulse://sync-prs',
          iconPath: process.execPath,
          iconIndex: 0,
          title: 'Sync GitHub PRs',
          description: 'Fetch open Pull Requests in Cockpit'
        },
        {
          program: process.execPath,
          arguments: 'codepulse://settings',
          iconPath: process.execPath,
          iconIndex: 0,
          title: 'Open Settings',
          description: 'Open CodePulse Settings & Key Vault'
        }
      ]);
    } catch {
      // Ignore if Windows JumpList blocked in restricted container
    }
  } else if (process.platform === 'darwin' && app.dock) {
    try {
      app.dock.setMenu(
        Menu.buildFromTemplate([
          { label: 'Run Comprehensive Audit', click: () => handleDeepLink(state, 'codepulse://scan?mode=comprehensive') },
          { label: 'Sync GitHub PRs', click: () => handleDeepLink(state, 'codepulse://sync-prs') },
          { label: 'Open Settings', click: () => handleDeepLink(state, 'codepulse://settings') }
        ])
      );
    } catch {
      // Ignore Dock errors
    }
  }
}

export function buildApplicationMenu(state: DesktopRuntimeState): void {
  const isMac = process.platform === 'darwin';
  const dispatch = (act: string) => dispatchMenuAction(state, act);
  const recentSubmenu: MenuItemConstructorOptions[] =
    state.recentScanEntries.length > 0
      ? state.recentScanEntries.map((r) => ({
          label: r.label,
          click: () => dispatch(`open-job:${r.id}`)
        }))
      : [{ label: 'No recent scans yet', enabled: false }];

  const template: MenuItemConstructorOptions[] = [
    ...(isMac
      ? ([
          {
            label: app.name,
            submenu: [
              { role: 'about' },
              { type: 'separator' },
              { label: 'Settings...', accelerator: 'CmdOrCtrl+,', click: () => dispatch('open-settings') },
              { type: 'separator' },
              { role: 'quit' }
            ]
          }
        ] as MenuItemConstructorOptions[])
      : []),
    {
      label: 'CodePulse',
      submenu: [
        { label: `CodePulse v${app.getVersion()}`, enabled: false },
        { label: 'Check for Updates...', click: () => dispatch('check-updates') },
        { type: 'separator' },
        { label: 'What\'s New...', click: () => dispatch('open-whats-new') },
        { label: 'Settings...', accelerator: 'CmdOrCtrl+,', click: () => dispatch('open-settings') },
        { label: 'Diagnostics & Live Activity Log...', click: () => dispatch('settings:advanced') },
        { label: 'Interactive Tour', click: () => dispatch('help:spotlight-tour') },
        { type: 'separator' },
        { label: 'Exit CodePulse', click: () => { state.isQuitting = true; app.quit(); } }
      ]
    },
    {
      label: 'Workspace',
      submenu: [
        { label: 'Open Local Repository...', accelerator: 'CmdOrCtrl+O', click: () => dispatch('open-local-repo') },
        { label: 'Scan Public Git URL...', accelerator: 'CmdOrCtrl+Shift+U', click: () => dispatch('open-git-url') },
        { label: 'Scan Live Website URL...', accelerator: 'CmdOrCtrl+Shift+L', click: () => dispatch('open-seo-live') },
        {
          label: 'Open Saved Report...',
          accelerator: 'CmdOrCtrl+Shift+O',
          click: async () => {
            const payload = await openSavedReportDialog(state).catch(() => null);
            if (payload && state.mainWindow && !state.mainWindow.isDestroyed()) {
              state.mainWindow.show();
              state.mainWindow.focus();
              state.mainWindow.webContents.send('codepulse:open-report-file', payload);
            }
          }
        },
        { label: 'Recent Scans & Reports', submenu: recentSubmenu },
        { type: 'separator' },
        {
          label: 'Export Current View',
          submenu: [
            { label: 'Markdown (.md)', click: () => dispatch('export-md') },
            { label: 'Interactive Report (.html)', click: () => dispatch('export-html') },
            { label: 'Executive Audit (.pdf)', click: () => dispatch('export-pdf') },
            { label: 'SARIF v2.1.0 (.sarif)', click: () => dispatch('export-sarif') },
            { label: 'CycloneDX SBOM', click: () => dispatch('export-sbom-cdx') },
            { label: 'SPDX SBOM', click: () => dispatch('export-sbom-spdx') }
          ]
        },
        { label: 'Backup / Restore Workspace...', click: () => dispatch('open-backup') }
      ]
    },
    {
      label: 'Audit',
      submenu: [
        { label: 'Full Repository Scan', accelerator: 'CmdOrCtrl+Shift+A', click: () => dispatch('scan-full') },
        { label: 'Deep Multi-Pass Audit', click: () => dispatch('scan-exhaustive') },
        { label: 'Test Suite Audit', click: () => dispatch('scan-test-suite') },
        { label: 'Review Local Uncommitted', click: () => dispatch('scan-local') },
        { label: 'Scan Main Branch', click: () => dispatch('scan-main') },
        { type: 'separator' },
        { label: 'CI Medic: Diagnose Failed PR', click: () => dispatch('ci-medic') },
        { label: 'Revalidate Fixed Findings', click: () => dispatch('revalidate') },
        { label: 'Generate Project Docs', click: () => dispatch('gen-docs') },
        { label: 'Install Git Hook', click: () => dispatch('install-hook') }
      ]
    },
    {
      label: 'View',
      submenu: [
        { label: 'Findings & Review', accelerator: 'CmdOrCtrl+1', click: () => dispatch('tab:findings') },
        { label: 'Dependency Graph', accelerator: 'CmdOrCtrl+2', click: () => dispatch('tab:graph') },
        { label: 'Main Audit & PageRank', accelerator: 'CmdOrCtrl+3', click: () => dispatch('tab:mainAudit') },
        { label: 'Security Trends & SBOM', accelerator: 'CmdOrCtrl+4', click: () => dispatch('tab:trends') },
        { label: 'SEO, GEO & Page Vitals', accelerator: 'CmdOrCtrl+5', click: () => dispatch('tab:seoGeo') },
        { label: 'Project Docs', accelerator: 'CmdOrCtrl+6', click: () => dispatch('tab:docs') },
        { label: 'Rules & Git Hooks', accelerator: 'CmdOrCtrl+7', click: () => dispatch('tab:rules') },
        { label: 'Agent Bridge (MCP)', accelerator: 'CmdOrCtrl+8', click: () => dispatch('tab:bridge') },
        { type: 'separator' },
        { label: 'Command Palette', accelerator: 'CmdOrCtrl+K', click: () => dispatch('cmd-palette') },
        { label: 'Toggle Sidebar', accelerator: 'CmdOrCtrl+B', click: () => dispatch('toggle-sidebar') },
        { label: 'Zen Focus Mode', accelerator: 'CmdOrCtrl+Shift+Z', click: () => dispatch('toggle-zen') },
        { label: 'AI Assistant Drawer', accelerator: 'CmdOrCtrl+L', click: () => dispatch('toggle-ai-drawer') },
        { label: 'Terminal Console', accelerator: 'CmdOrCtrl+`', click: () => dispatch('toggle-runner') },
        { type: 'separator' },
        {
          label: 'Switch Theme',
          submenu: DESKTOP_THEMES_MENU.map((t) => ({
            label: t.label,
            click: () => dispatch(`switch-theme:${t.id}`)
          }))
        },
        {
          label: 'Language',
          submenu: [
            { label: 'English', click: () => dispatch('switch-lang:en') },
            { label: 'العربية (Arabic RTL)', click: () => dispatch('switch-lang:ar') },
            { label: 'Español (Spanish)', click: () => dispatch('switch-lang:es') },
            { label: 'Français (French)', click: () => dispatch('switch-lang:fr') },
            { label: 'Deutsch (German)', click: () => dispatch('switch-lang:de') },
            { label: '简体中文 (Chinese)', click: () => dispatch('switch-lang:zh') },
            { label: '日本語 (Japanese)', click: () => dispatch('switch-lang:ja') },
            { label: 'Português (Portuguese)', click: () => dispatch('switch-lang:pt') },
            { label: '한국어 (Korean)', click: () => dispatch('switch-lang:ko') }
          ]
        },
        { type: 'separator' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { role: 'resetZoom' },
        { role: 'togglefullscreen' },
        ...(!app.isPackaged ? ([{ role: 'toggleDevTools' }] as MenuItemConstructorOptions[]) : [])
      ]
    },
    {
      label: 'Window',
      submenu: [
        { role: 'minimize' },
        {
          label: 'Maximize / Restore',
          click: () => {
            if (state.mainWindow) state.mainWindow.isMaximized() ? state.mainWindow.unmaximize() : state.mainWindow.maximize();
          }
        },
        { label: 'Minimize to Tray', click: () => state.mainWindow?.hide() },
        { label: 'Reset Window Size', click: () => { state.mainWindow?.setSize(1400, 900); state.mainWindow?.center(); } },
        { label: 'Reload Cockpit', role: 'reload' },
        { type: 'separator' },
        { label: 'Documentation Wiki', click: () => void shell.openExternal('https://github.com/codepulse-oss/CodePulse/wiki') },
        { label: 'Report an Issue', click: () => void shell.openExternal('https://github.com/codepulse-oss/CodePulse/issues') }
      ]
    }
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

export function createMainWindow(state: DesktopRuntimeState, baseDir: string, url: string): BrowserWindow {
  const resourcesRoot = resolveResourcesRoot(baseDir);
  const iconPath = path.join(resourcesRoot, 'icon.png');
  const preloadPath = path.join(baseDir, 'preload.cjs');
  const isMac = process.platform === 'darwin';
  const workArea = screen.getPrimaryDisplay().workAreaSize;
  const clampedMinWidth = Math.min(960, Math.max(640, workArea.width - 24));
  const clampedMinHeight = Math.min(600, Math.max(480, workArea.height - 24));
  const winWidth = Math.min(1400, Math.max(clampedMinWidth, workArea.width - 40));
  const winHeight = Math.min(900, Math.max(clampedMinHeight, workArea.height - 40));

  const win = new BrowserWindow({
    width: winWidth,
    height: winHeight,
    minWidth: clampedMinWidth,
    minHeight: clampedMinHeight,
    show: false,
    frame: isMac ? true : false,
    ...(isMac ? { titleBarStyle: 'hidden' as const, trafficLightPosition: { x: 14, y: 12 } } : {}),
    title: `CodePulse v${app.getVersion()} — AI Code Intelligence, Security & Visibility Cockpit`,
    backgroundColor:
      state.desktopPrefs.theme === 'light' || state.desktopPrefs.theme === 'paper' || state.desktopPrefs.theme === 'blush'
        ? '#f8f9fc'
        : '#0c0e12',
    ...(fs.existsSync(iconPath) ? { icon: iconPath } : {}),
    webPreferences: {
      preload: fs.existsSync(preloadPath) ? preloadPath : undefined,
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true
    }
  });
  if (!isMac) {
    win.setMenuBarVisibility(false);
  }
  win.on('maximize', () => {
    if (!win.isDestroyed()) win.webContents.send('codepulse:window-maximized', true);
  });
  win.on('unmaximize', () => {
    if (!win.isDestroyed()) win.webContents.send('codepulse:window-maximized', false);
  });

  win.once('ready-to-show', () => {
    win.show();
  });

  win.webContents.setWindowOpenHandler(({ url: targetUrl }) => {
    if (!targetUrl.startsWith(url) && /^https?:\/\//i.test(targetUrl)) {
      void shell.openExternal(targetUrl);
      return { action: 'deny' };
    }
    return targetUrl.startsWith(url) ? { action: 'allow' } : { action: 'deny' };
  });

  win.webContents.on('will-navigate', (event, targetUrl) => {
    if (!targetUrl.startsWith(url) && /^https?:\/\//i.test(targetUrl)) {
      event.preventDefault();
      void shell.openExternal(targetUrl);
    }
  });

  win.webContents.on('render-process-gone', (_event, details) => {
    const err = new Error(`Renderer process gone: ${details.reason} (exitCode=${details.exitCode})`);
    writeLocalCrashLogSync({ component: 'desktop-renderer', error: err, detail: `reason=${details.reason}` });
    state.workerProc?.postMessage({
      type: 'report_crash',
      component: 'desktop-renderer',
      errorCode: `RENDERER_${String(details.reason || 'GONE').toUpperCase()}`,
      message: err.message
    });
    if (!state.isQuitting && !win.isDestroyed()) {
      void dialog
        .showMessageBox(win, {
          type: 'warning',
          title: 'CodePulse Display Recovery',
          message: 'The CodePulse UI view encountered an unexpected interruption.',
          detail: 'Diagnostics were saved cleanly to ~/.codepulse/crash.log (with secrets & paths scrubbed).',
          buttons: ['Reload Cockpit', 'Dismiss'],
          defaultId: 0
        })
        .then((res) => {
          if (res.response === 0 && !win.isDestroyed()) {
            void win.loadURL(url);
          }
        })
        .catch(() => undefined);
    }
  });

  void win.loadURL(url);

  win.on('close', (event) => {
    if (!state.isQuitting && state.desktopPrefs.closeAction === 'tray') {
      event.preventDefault();
      win.hide();
    } else if (!state.isQuitting) {
      state.isQuitting = true;
      app.quit();
    }
  });

  return win;
}
