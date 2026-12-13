import fs from 'node:fs';
import path from 'node:path';
import { app, BrowserWindow, safeStorage, Tray, type UtilityProcess } from 'electron';
import type { DesktopPreferences } from '@codepulse-oss/web';
import type { DesktopUpdaterManager } from '../updater.js';

export const DESKTOP_THEMES_MENU = [
  { id: 'obsidian', label: 'Obsidian Dark' },
  { id: 'slate', label: 'Midnight Slate' },
  { id: 'nord', label: 'Nord Arctic' },
  { id: 'tokyo', label: 'Tokyo Night' },
  { id: 'emerald', label: 'Emerald Terminal' },
  { id: 'rose', label: 'Rosé Pine' },
  { id: 'dracula', label: 'Dracula Violet' },
  { id: 'amber', label: 'Solar Amber' },
  { id: 'light', label: 'Clean Light' },
  { id: 'paper', label: 'Warm Paper' },
  { id: 'pink', label: 'Sakura Pink' },
  { id: 'blush', label: 'Blush Rose Light' },
  { id: 'catppuccin', label: 'Catppuccin Mocha' },
  { id: 'gruvbox', label: 'Gruvbox Warm' },
  { id: 'synthwave', label: 'Synthwave Night' },
  { id: 'ocean', label: 'Oceanic Deep' },
  { id: 'forest', label: 'Evergreen Moss' },
  { id: 'crimson', label: 'Crimson Velvet' },
  { id: 'solarized', label: 'Solarized Day' },
  { id: 'contrast', label: 'High-Contrast OLED' }
];

export const MAX_WORKER_RESPAWN_ATTEMPTS = 3;

export interface DesktopRuntimeState {
  mainWindow: BrowserWindow | null;
  tray: Tray | null;
  workerProc: UtilityProcess | null;
  workerPidFilePath: string | null;
  workerReady: boolean;
  workerLastReadyAt: number;
  workerRespawnAttempts: number;
  workerShutdownWaiters: Array<() => void>;
  installerTeardownActive: boolean;
  updaterManager: DesktopUpdaterManager | null;
  isQuitting: boolean;
  workerShutdownDone: boolean;
  notifiedDoneJobIds: Set<string>;
  queueStats: { active: number; pending: number; concurrency: number };
  recentScanEntries: Array<{ id: string; label: string }>;
  pendingDeepLinkUrl: string | null;
  rendererReady: boolean;
  pendingMenuActions: string[];
  desktopPrefs: DesktopPreferences;
}

export function createDesktopState(): DesktopRuntimeState {
  return {
    mainWindow: null,
    tray: null,
    workerProc: null,
    workerPidFilePath: null,
    workerReady: false,
    workerLastReadyAt: 0,
    workerRespawnAttempts: 0,
    workerShutdownWaiters: [],
    installerTeardownActive: false,
    updaterManager: null,
    isQuitting: false,
    workerShutdownDone: false,
    notifiedDoneJobIds: new Set<string>(),
    queueStats: { active: 0, pending: 0, concurrency: 4 },
    recentScanEntries: [],
    pendingDeepLinkUrl: null,
    rendererReady: false,
    pendingMenuActions: [],
    desktopPrefs: {
      closeAction: 'tray',
      openAtLogin: false,
      checkUpdatesOnStartup: true,
      autoDownloadUpdates: false,
      muteNotifications: false,
      hwAccel: true
    }
  };
}

export function resolveResourcesRoot(baseDir: string): string {
  if (app.isPackaged) {
    return process.resourcesPath;
  }
  return path.resolve(baseDir, '../resources');
}

export function loadDesktopPrefs(prefsPath: string): DesktopPreferences {
  try {
    if (fs.existsSync(prefsPath)) {
      const parsed = JSON.parse(fs.readFileSync(prefsPath, 'utf8')) as Partial<DesktopPreferences>;
      return {
        closeAction: parsed.closeAction === 'quit' ? 'quit' : 'tray',
        openAtLogin: Boolean(parsed.openAtLogin ?? app.getLoginItemSettings().openAtLogin),
        checkUpdatesOnStartup: parsed.checkUpdatesOnStartup !== false,
        autoDownloadUpdates: Boolean(parsed.autoDownloadUpdates),
        muteNotifications: Boolean(parsed.muteNotifications),
        hwAccel: parsed.hwAccel !== false,
        ...(typeof parsed.theme === 'string' && parsed.theme ? { theme: parsed.theme } : {}),
        ...(typeof parsed.language === 'string' && parsed.language ? { language: parsed.language } : {})
      };
    }
  } catch {
    // Use clean defaults
  }
  return {
    closeAction: 'tray',
    openAtLogin: app.getLoginItemSettings().openAtLogin,
    checkUpdatesOnStartup: true,
    autoDownloadUpdates: false,
    muteNotifications: false,
    hwAccel: true
  };
}

export function saveDesktopPrefs(prefsPath: string, next: DesktopPreferences): void {
  try {
    fs.mkdirSync(path.dirname(prefsPath), { recursive: true });
    fs.writeFileSync(prefsPath, JSON.stringify(next, null, 2), 'utf8');
  } catch {
    // Ignore disk errors
  }
}

export function loadUserEnvFile(envPath: string): void {
  try {
    if (!fs.existsSync(envPath)) return;
    const raw = fs.readFileSync(envPath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '').replace(/\\n/g, '\n');
      if (key && !(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch {
    // Ignore malformed user .env
  }
}

export function loadEncryptedVault(vaultPath: string): void {
  try {
    if (!fs.existsSync(vaultPath) || !safeStorage.isEncryptionAvailable()) return;
    const raw = JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as Record<string, string>;
    for (const [k, encBase64] of Object.entries(raw)) {
      if (!encBase64) continue;
      const decrypted = safeStorage.decryptString(Buffer.from(encBase64, 'base64'));
      if (decrypted && !(k in process.env)) {
        process.env[k] = decrypted;
      }
    }
  } catch {
    // Ignore unreadable vault
  }
}

export function saveEncryptedVault(vaultPath: string, updates: Record<string, string>): boolean {
  try {
    if (!safeStorage.isEncryptionAvailable()) return false;
    const current = fs.existsSync(vaultPath)
      ? (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as Record<string, string>)
      : {};
    for (const [k, v] of Object.entries(updates)) {
      current[k] = safeStorage.encryptString(v).toString('base64');
      process.env[k] = v;
    }
    fs.mkdirSync(path.dirname(vaultPath), { recursive: true });
    fs.writeFileSync(vaultPath, JSON.stringify(current, null, 2), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}
