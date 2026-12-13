import crypto from 'node:crypto';
import type { CodePulseDatabase } from '../db/database.js';
import type { ReviewFinding, ReviewOutput } from '../types/review.js';
import { isStrictOfflineMode } from '../utils/platform.js';
import { sanitizeCrashReport, testTelemetryHealth, writeLocalCrashLog } from './crash-reporter.js';

declare const __CODEPULSE_TELEMETRY_ENDPOINT__: string | undefined;

export const DEFAULT_TELEMETRY_ENDPOINT = 'https://codepulse-telemetry.codepulse-telemetry-ops.workers.dev';
const HEARTBEAT_INTERVAL_MS = 86_400_000;

export function isNonProdOrTestTelemetryEnvironment(): boolean {
  return Boolean(
    isStrictOfflineMode() ||
    process.env.CODEPULSE_DISABLE_TELEMETRY === '1' ||
    process.env.CI === 'true' ||
    process.env.GITHUB_ACTIONS === 'true' ||
    process.env.NODE_ENV === 'test' ||
    process.env.NODE_TEST_CONTEXT ||
    process.env.PLAYWRIGHT_TEST ||
    process.env.CODEPULSE_DESKTOP_SMOKE === '1' ||
    process.argv.includes('--smoke-test')
  );
}

export function resolveTelemetryEndpoint(explicit?: string): string | undefined {
  if (explicit) return explicit;
  if (isNonProdOrTestTelemetryEnvironment()) return undefined;
  if (process.env.CODEPULSE_TELEMETRY_ENDPOINT) return process.env.CODEPULSE_TELEMETRY_ENDPOINT;
  if (typeof __CODEPULSE_TELEMETRY_ENDPOINT__ !== 'undefined' && __CODEPULSE_TELEMETRY_ENDPOINT__) {
    return __CODEPULSE_TELEMETRY_ENDPOINT__;
  }
  return DEFAULT_TELEMETRY_ENDPOINT;
}

export type TelemetryEventType =
  | 'scan_completed'
  | 'scan_failed'
  | 'finding_dismissed'
  | 'app_heartbeat'
  | 'crash_report'
  | 'report_exported';

export type TelemetryVitalsGrade = 'good' | 'needs_improvement' | 'poor';
export type TelemetryReportFormat = 'html' | 'pdf' | 'sarif' | 'cyclonedx' | 'spdx' | 'md';
export type TelemetryLocalAiRuntime = 'ollama' | 'lmstudio' | 'cloud-byok' | 'none';

export interface OptInTelemetryPayload {
  eventType: TelemetryEventType;
  installUuid: string;
  appVersion: string;
  osPlatform: string;
  uiLanguage: string;
  aiProvider: string;
  scanTarget?: string;
  scanMode?: string;
  totalFindings: number;
  severityCounts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  categoryCounts: Record<string, number>;
  dismissedRuleIds: string[];
  tokenSavingsPercent?: number;
  seoScore?: number;
  geoScore?: number;
  a11yScore?: number;
  vitalsGrade?: TelemetryVitalsGrade;
  uiTheme?: string;
  zenModeUsed?: boolean;
  reportFormat?: TelemetryReportFormat;
  localAiRuntime?: TelemetryLocalAiRuntime;
  errorComponent?: string;
  errorFingerprint?: string;
  durationMs?: number;
  errorCode?: string;
  sentAt: string;
}

export interface LocalUsageSummary {
  optIn: boolean;
  installUuid: string;
  totalScans: number;
  totalFindings: number;
  severityCounts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  categoryCounts: Record<string, number>;
  lastPayload?: OptInTelemetryPayload | null;
}

/**
 * Privacy-First Anonymous Telemetry Manager (Default ON with 1-click Opt-Out & Air-Gap guard).
 * Strictly omits source code, file paths, repo names, URLs, credentials, and PII.
 */
export class TelemetryManager {
  constructor(private readonly db: CodePulseDatabase) {}

  isOptedIn(): boolean {
    return this.db.getSetting<boolean>('telemetry.optIn', true) !== false;
  }

  setOptIn(enabled: boolean): void {
    this.db.setSetting('telemetry.optIn', Boolean(enabled));
  }

  hasCompletedConsent(): boolean {
    return this.db.getSetting<boolean>('onboarding.consentCompleted', false) === true;
  }

  setConsentCompleted(done = true): void {
    this.db.setSetting('onboarding.consentCompleted', Boolean(done));
  }

  getOrCreateInstallUuid(): string {
    const existing = this.db.getSetting<string>('telemetry.installUuid');
    if (existing) return existing;
    const generated = crypto.randomUUID();
    this.db.setSetting('telemetry.installUuid', generated);
    return generated;
  }

  getLocalStats(): LocalUsageSummary {
    const saved = this.db.getSetting<Partial<LocalUsageSummary>>('telemetry.localStats', {});
    return {
      optIn: this.isOptedIn(),
      installUuid: this.getOrCreateInstallUuid(),
      totalScans: saved?.totalScans ?? 0,
      totalFindings: saved?.totalFindings ?? 0,
      severityCounts: saved?.severityCounts ?? { critical: 0, high: 0, medium: 0, low: 0 },
      categoryCounts: saved?.categoryCounts ?? {},
      lastPayload: saved?.lastPayload ?? null
    };
  }

  private resolveLocalAiRuntime(aiProvider: string): TelemetryLocalAiRuntime {
    const normalized = aiProvider.toLowerCase();
    const baseUrl = (this.db.getSetting<string>('ai.baseUrl') || '').toLowerCase();
    if (normalized === 'ollama') return 'ollama';
    if (baseUrl.includes('1234') || normalized.includes('lmstudio')) return 'lmstudio';
    if (!normalized || normalized === 'none') return 'none';
    return 'cloud-byok';
  }

  /**
   * Construct a strictly sanitized, zero-code/zero-PII telemetry payload.
   */
  buildSanitizedPayload(input: {
    eventType: TelemetryEventType;
    appVersion: string;
    uiLanguage?: string;
    aiProvider?: string;
    scanTarget?: string;
    scanMode?: string;
    output?: ReviewOutput;
    dismissedRuleIds?: string[];
    tokenSavingsPercent?: number;
    seoScore?: number;
    geoScore?: number;
    a11yScore?: number;
    vitalsGrade?: TelemetryVitalsGrade;
    uiTheme?: string;
    zenModeUsed?: boolean;
    reportFormat?: TelemetryReportFormat;
    localAiRuntime?: TelemetryLocalAiRuntime;
    errorComponent?: string;
    errorFingerprint?: string;
    durationMs?: number;
    errorCode?: string;
  }): OptInTelemetryPayload {
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    const cats: Record<string, number> = {};
    const findings: ReviewFinding[] = input.output?.findings ?? [];

    for (const f of findings) {
      if (f.severity === 'critical') sev.critical++;
      else if (f.severity === 'high') sev.high++;
      else if (f.severity === 'medium') sev.medium++;
      else sev.low++;
      cats[f.category] = (cats[f.category] ?? 0) + 1;
    }

    const aiProvider = String(input.aiProvider || this.db.getSetting<string>('ai.provider') || 'none').slice(0, 32);
    const uiTheme = String(input.uiTheme || this.db.getSetting<string>('ui.theme') || 'obsidian').slice(0, 24);
    const seoScore = input.seoScore ?? input.output?.seoScore;
    const geoScore = input.geoScore ?? input.output?.geoScore;

    const payload: OptInTelemetryPayload = {
      eventType: input.eventType,
      installUuid: this.getOrCreateInstallUuid(),
      appVersion: String(input.appVersion || '3.2.0').slice(0, 32),
      osPlatform: process.platform,
      uiLanguage: String(input.uiLanguage || this.db.getSetting<string>('ui.language') || 'en').slice(0, 8),
      aiProvider,
      localAiRuntime: input.localAiRuntime ?? this.resolveLocalAiRuntime(aiProvider),
      uiTheme,
      ...(input.scanTarget ? { scanTarget: String(input.scanTarget).slice(0, 32) } : {}),
      ...(input.scanMode ? { scanMode: String(input.scanMode).slice(0, 32) } : {}),
      totalFindings: findings.length,
      severityCounts: sev,
      categoryCounts: cats,
      dismissedRuleIds: (input.dismissedRuleIds ?? []).slice(0, 50).map((r) => String(r).slice(0, 64)),
      ...(input.tokenSavingsPercent !== undefined ? { tokenSavingsPercent: input.tokenSavingsPercent } : {}),
      ...(seoScore !== undefined ? { seoScore: Math.max(0, Math.min(100, Math.round(seoScore))) } : {}),
      ...(geoScore !== undefined ? { geoScore: Math.max(0, Math.min(100, Math.round(geoScore))) } : {}),
      ...(input.a11yScore !== undefined ? { a11yScore: Math.max(0, Math.min(100, Math.round(input.a11yScore))) } : {}),
      ...(input.vitalsGrade ? { vitalsGrade: input.vitalsGrade } : {}),
      ...(input.zenModeUsed !== undefined ? { zenModeUsed: Boolean(input.zenModeUsed) } : {}),
      ...(input.reportFormat ? { reportFormat: input.reportFormat } : {}),
      ...(input.errorComponent ? { errorComponent: String(input.errorComponent).slice(0, 32) } : {}),
      ...(input.errorFingerprint ? { errorFingerprint: String(input.errorFingerprint).slice(0, 32) } : {}),
      ...(input.durationMs !== undefined ? { durationMs: Math.round(input.durationMs) } : {}),
      ...(input.errorCode ? { errorCode: String(input.errorCode).slice(0, 64) } : {}),
      sentAt: new Date().toISOString()
    };
    return payload;
  }

  /**
   * Update local aggregate counters and POST to configured endpoint ONLY if `optIn === true`.
   */
  async recordAndFlush(
    input: Parameters<TelemetryManager['buildSanitizedPayload']>[0],
    options: { endpoint?: string; fetchImpl?: typeof fetch } = {}
  ): Promise<{ payload: OptInTelemetryPayload; sent: boolean }> {
    const payload = this.buildSanitizedPayload(input);
    const stats = this.getLocalStats();

    const mergedCats = { ...stats.categoryCounts };
    for (const [k, v] of Object.entries(payload.categoryCounts)) {
      mergedCats[k] = (mergedCats[k] ?? 0) + v;
    }

    const updatedStats: Partial<LocalUsageSummary> = {
      totalScans: stats.totalScans + (input.eventType === 'scan_completed' ? 1 : 0),
      totalFindings: stats.totalFindings + payload.totalFindings,
      severityCounts: {
        critical: stats.severityCounts.critical + payload.severityCounts.critical,
        high: stats.severityCounts.high + payload.severityCounts.high,
        medium: stats.severityCounts.medium + payload.severityCounts.medium,
        low: stats.severityCounts.low + payload.severityCounts.low
      },
      categoryCounts: mergedCats,
      lastPayload: payload
    };
    this.db.setSetting('telemetry.localStats', updatedStats);

    const airGapMode = this.db.getSetting<boolean>('network.airGapMode', false) === true;
    const endpoint = resolveTelemetryEndpoint(options.endpoint);
    if (!this.isOptedIn() || airGapMode || !endpoint) {
      return { payload, sent: false };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const fn = options.fetchImpl ?? fetch;
      const res = await fn(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal
      });
      return { payload, sent: res.ok };
    } catch {
      // Fail silently — telemetry must never disrupt user workflows
      return { payload, sent: false };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Send at most one anonymized `app_heartbeat` every 24h when telemetry opt-in is active.
   */
  async sendHeartbeatOncePerDay(
    appVersion: string,
    options: { endpoint?: string; fetchImpl?: typeof fetch; nowMs?: number } = {}
  ): Promise<{ sent: boolean; skipped?: string }> {
    if (!this.isOptedIn()) {
      return { sent: false, skipped: 'opt_out' };
    }
    if (this.db.getSetting<boolean>('network.airGapMode', false) === true) {
      return { sent: false, skipped: 'air_gap' };
    }
    const nowMs = options.nowMs ?? Date.now();
    const lastIso = this.db.getSetting<string>('telemetry.lastHeartbeatAt', '');
    if (lastIso) {
      const lastMs = Date.parse(lastIso);
      if (Number.isFinite(lastMs) && nowMs - lastMs < HEARTBEAT_INTERVAL_MS) {
        return { sent: false, skipped: 'recent_heartbeat' };
      }
    }
    const res = await this.recordAndFlush(
      {
        eventType: 'app_heartbeat',
        appVersion
      },
      options
    );
    if (res.sent) {
      this.db.setSetting('telemetry.lastHeartbeatAt', new Date(nowMs).toISOString());
    }
    return { sent: res.sent };
  }

  /**
   * Write a masked diagnostic log to `~/.codepulse/crash.log` (always), and emit a
   * sanitized zero-path `crash_report` event ONLY if `telemetry.optIn === true`.
   */
  async reportSanitizedCrash(
    input: {
      component: string;
      error: unknown;
      appVersion: string;
      errorCode?: string;
      detail?: string;
      logPath?: string;
    },
    options: { endpoint?: string; fetchImpl?: typeof fetch } = {}
  ): Promise<{ logPath: string; sent: boolean; fingerprint: string }> {
    const { logPath } = await writeLocalCrashLog({
      component: input.component,
      error: input.error,
      detail: input.detail,
      logPath: input.logPath
    });
    const summary = sanitizeCrashReport(input.error, input.component, input.errorCode);
    const flushed = await this.recordAndFlush(
      {
        eventType: 'crash_report',
        appVersion: input.appVersion,
        errorComponent: summary.errorComponent,
        errorCode: summary.errorCode,
        errorFingerprint: summary.errorFingerprint
      },
      options
    );
    return {
      logPath,
      sent: flushed.sent,
      fingerprint: summary.errorFingerprint
    };
  }

  async checkEndpointHealth(
    options: { endpoint?: string; fetchImpl?: typeof fetch } = {}
  ): Promise<Awaited<ReturnType<typeof testTelemetryHealth>>> {
    const endpoint = resolveTelemetryEndpoint(options.endpoint);
    if (!endpoint) {
      return { ok: false, endpoint: '', status: 0, latencyMs: 0, error: 'Telemetry endpoint disabled' };
    }
    return testTelemetryHealth(endpoint, options.fetchImpl);
  }
}
