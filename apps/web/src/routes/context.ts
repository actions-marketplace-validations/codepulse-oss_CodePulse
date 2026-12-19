import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Octokit } from '@octokit/rest';
import {
  PROVIDER_REGISTRY,
  resolveProviderDescriptor,
  type AiProfileRecord,
  type AiProviderConfig,
  type AiProviderKind,
  type CodePulseDatabase
} from '@codepulse-oss/core';

export const AI_PROVIDER_KEY_ENV: Record<string, string> = {
  ...Object.fromEntries(PROVIDER_REGISTRY.map((p) => [p.id, p.envKeyName])),
  'pollinations-free': 'POLLINATIONS_API_KEY',
  gemini: 'GEMINI_API_KEY',
  openai: 'OPENAI_API_KEY',
  anthropic: 'ANTHROPIC_API_KEY',
  groq: 'GROQ_API_KEY',
  cerebras: 'CEREBRAS_API_KEY',
  deepseek: 'DEEPSEEK_API_KEY',
  mistral: 'MISTRAL_API_KEY',
  xai: 'XAI_API_KEY',
  together: 'TOGETHER_API_KEY',
  'github-models': 'GITHUB_TOKEN',
  openrouter: 'OPENROUTER_API_KEY',
  ollama: 'CODEPULSE_AI_API_KEY',
  lmstudio: 'CODEPULSE_AI_API_KEY',
  'openai-compatible': 'CUSTOM_OPENAI_API_KEY'
};

export function getProviderKeyEnv(providerId: string): string {
  return AI_PROVIDER_KEY_ENV[providerId] ?? resolveProviderDescriptor(providerId)?.envKeyName ?? 'CODEPULSE_AI_API_KEY';
}
import type { JobQueueManager } from '@codepulse-oss/mcp';
import type { PrEventTrigger } from '@codepulse-oss/github';

export interface UpdateStatusPayload {
  currentVersion: string;
  status: 'idle' | 'checking' | 'up-to-date' | 'available' | 'downloading' | 'downloaded' | 'error';
  latestVersion?: string;
  releaseNotes?: string;
  downloadPercent?: number;
  downloadSpeedBps?: number;
  transferredBytes?: number;
  totalBytes?: number;
  errorMessage?: string;
  isDesktop?: boolean;
  manualDownloadOnly?: boolean;
  releaseUrl?: string;
  downloadedFilePath?: string;
  loopDetected?: boolean;
  isPortable?: boolean;
}

export interface DesktopPreferences {
  closeAction: 'tray' | 'quit';
  openAtLogin: boolean;
  checkUpdatesOnStartup: boolean;
  autoDownloadUpdates: boolean;
  muteNotifications?: boolean;
  hwAccel?: boolean;
  theme?: string;
  language?: string;
}

export interface DesktopBridge {
  getUpdateStatus: () => UpdateStatusPayload | Promise<UpdateStatusPayload>;
  checkForUpdates: () => Promise<UpdateStatusPayload>;
  downloadUpdate: () => Promise<UpdateStatusPayload>;
  cancelUpdateDownload?: () => Promise<UpdateStatusPayload>;
  installUpdateAndRestart: () => void | Promise<void>;
  pickLocalFolder?: () => Promise<string | null>;
  getDesktopPrefs?: () => Promise<DesktopPreferences>;
  setDesktopPrefs?: (patch: Partial<DesktopPreferences>) => Promise<DesktopPreferences>;
  exportPdf?: (html: string, suggestedFilename: string) => Promise<{ saved: boolean; path?: string }>;
  openLogsFolder?: () => Promise<boolean>;
}

export interface SecretVaultAdapter {
  saveSecrets: (updates: Record<string, string>) => Promise<void>;
  loadSecrets?: () => Promise<Record<string, string>>;
}

export interface ServerOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  envPath?: string;
  authToken?: string;
  concurrency?: number;
  publicDir?: string;
  fetchImpl?: typeof fetch;
  octokitOverride?: Octokit;
  pollIntervalSeconds?: number;
  skipRemoteSync?: boolean;
  secretVault?: SecretVaultAdapter;
  desktopBridge?: DesktopBridge;
  appVersion?: string;
}

export interface PendingPrNotice {
  key: string;
  owner: string;
  repo: string;
  prNumber: number;
  headSha: string;
  baseRef: string;
  headRef: string;
  title?: string;
  installationId?: number;
  detectedAt: string;
}

export interface CodePulseAppInstance {
  app: FastifyInstance;
  db: CodePulseDatabase;
  queue: JobQueueManager;
  url: string;
  pollNow: (opts?: { autoEnqueue?: boolean }) => Promise<{
    polledRepos: number;
    triggers: PrEventTrigger[];
    pendingPrs: PendingPrNotice[];
  }>;
  close: () => Promise<void>;
}

export interface WebServerContext {
  app: FastifyInstance;
  db: CodePulseDatabase;
  queue: JobQueueManager;
  options: ServerOptions;
  appVer: string;
  host: string;
  port: number;
  envPath: string;
  reposCacheRoot: string;
  authToken?: string;
  pendingPrNotices: Map<string, PendingPrNotice>;
  resolveHttpWorkspacePath: (candidate: string | undefined, repoLocalPath?: string | null) => string | undefined;
  resolveRepoOctokit: (
    opts?: number | { installationId?: number; owner?: string; repo?: string; preferUserAuth?: boolean }
  ) => Promise<{ octokit: Octokit; token?: string; authMode?: string } | null>;
  resolveActiveAiConfig: (overrides?: Partial<AiProviderConfig> & { profileId?: string }) => AiProviderConfig;
  persistSecretsRecord: (updates: Record<string, string | undefined>) => Promise<void>;
  profileEnvPrefix: (profileId: string) => string;
  sanitizeProfileForApi: (p: AiProfileRecord) => AiProfileRecord;
  broadcastWsPayload: (payload: unknown) => void;
  trackBackgroundTask: (promise: Promise<void>) => void;
  handlePrEventTrigger: (trigger: PrEventTrigger, opts?: { source?: 'poll' | 'webhook' | 'manual' }) => Promise<void>;
  refreshPoller: () => Promise<void>;
  pollNow: (opts?: { autoEnqueue?: boolean }) => Promise<{
    polledRepos: number;
    triggers: PrEventTrigger[];
    pendingPrs: PendingPrNotice[];
  }>;
  setPollIntervalSeconds: (seconds: number) => void;
  getPollIntervalSeconds: () => number;
  isPollerActive: () => boolean;
  isServerClosing: () => boolean;
  applyRepoAutomationRuntime?: (repoId: string) => void;
  stopRepoAutomation?: (repoId: string) => void;
  stopAllRepoAutomation?: () => void;
}

export function verifyAuthToken(provided: string | undefined, expected: string): boolean {
  if (!provided) return false;
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

export function maskSecretTail(val: string | undefined): string {
  if (!val) return '';
  return val.length <= 4 ? '****' : `****${val.slice(-4)}`;
}
