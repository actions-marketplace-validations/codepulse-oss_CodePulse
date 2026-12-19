import { parentPort, workerData } from 'node:worker_threads';
import {
  ByokAiClient,
  CodePulseDatabase,
  CodePulseReviewEngine,
  getFlightRecorder,
  resolveAiConfigFromEnv,
  scanMainBranch,
  shutdownSmtSolver,
  type AuditDepth,
  type FlightRecorderEntry,
  type ReviewMode,
  type ReviewOutput,
  type ReviewProgressEvent,
  type ReviewTarget
} from '@codepulse-oss/core';

export interface ScanWorkerPayload {
  dbPath: string;
  jobId: string;
  repoId: string;
  effectiveRepoPath: string;
  target: ReviewTarget;
  mode: ReviewMode;
  auditDepth?: AuditDepth;
  resumeCheckpoint?: boolean;
  executeTests?: boolean;
  baseRef?: string;
  headRef?: string;
  prNumber?: number;
  prScope?: 'auto_incremental' | 'full_pr' | 'single_commit';
  targetCommitSha?: string;
  directoryPath?: string;
  enableExternalSast?: boolean;
  explicitUserCap?: number;
  enableOsv: boolean;
  enableRadar: boolean;
  includeSeoGeo: boolean;
  profileId?: string;
  discoveryProfileId?: string;
  verifierProfileId?: string;
  autofixProfileId?: string;
}

export type ScanWorkerOutboundMessage =
  | { type: 'flight'; entry: FlightRecorderEntry }
  | { type: 'progress'; progressEvent: ReviewProgressEvent }
  | {
      type: 'done';
      output: ReviewOutput;
      tokensUsed: number;
      costUsd: number;
      modelBadge: string;
      verifierBadge: string;
    }
  | { type: 'error'; name: string; message: string };

function buildProfileAiConfig(
  db: CodePulseDatabase,
  profileId: string | undefined,
  shared: {
    airGapMode: boolean;
    proxyUrl?: string;
    fallbackChain?: Array<Omit<ReturnType<typeof resolveAiConfigFromEnv>, 'fallbackProvider' | 'fallbackChain'>>;
  }
): ReturnType<typeof resolveAiConfigFromEnv> | undefined {
  const profiles =
    db.getSetting<
      Array<{
        id: string;
        provider: string;
        model: string;
        fastModel?: string;
        baseUrl?: string;
        temperature?: number;
        maxOutputTokens?: number;
        timeoutSec?: number;
        privacyFirewall?: boolean;
      }>
    >('ai.profiles', []) ?? [];
  const profile = profileId ? profiles.find((p) => p.id === profileId) : undefined;
  if (!profile) return undefined;

  const envPrefix = `CODEPULSE_PROFILE_${profile.id.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;
  const profileApiKey = process.env[`${envPrefix}_KEY`] || undefined;
  let customHeaders: Record<string, string> | undefined;
  const rawHeaders = process.env[`${envPrefix}_HEADERS`];
  if (rawHeaders) {
    try {
      customHeaders = JSON.parse(rawHeaders) as Record<string, string>;
    } catch {
      // Ignore malformed headers
    }
  }

  return resolveAiConfigFromEnv({
    provider: profile.provider as ReturnType<typeof resolveAiConfigFromEnv>['provider'],
    model: profile.model,
    ...(profile.fastModel ? { fastModel: profile.fastModel } : {}),
    ...(profile.baseUrl ? { baseUrl: profile.baseUrl } : {}),
    ...(profileApiKey ? { apiKey: profileApiKey } : {}),
    ...(profile.temperature !== undefined ? { temperature: profile.temperature } : {}),
    ...(profile.maxOutputTokens ? { maxOutputTokens: profile.maxOutputTokens } : {}),
    ...(customHeaders ? { customHeaders } : {}),
    timeoutMs: (profile.timeoutSec ?? 90) * 1000,
    airGapMode: shared.airGapMode,
    proxyUrl: shared.proxyUrl,
    privacyFirewall: profile.privacyFirewall !== false,
    ...(shared.fallbackChain?.length ? { fallbackChain: shared.fallbackChain } : {})
  });
}

function createWorkerAiClients(
  db: CodePulseDatabase,
  overrides: {
    profileId?: string;
    discoveryProfileId?: string;
    verifierProfileId?: string;
    autofixProfileId?: string;
  }
): {
  primary: ByokAiClient;
  byStage: { discovery: ByokAiClient; verifier: ByokAiClient; autofix: ByokAiClient };
} {
  const airGapMode = db.getSetting<boolean>('network.airGapMode', false) === true;
  const proxyUrl = db.getSetting<string>('network.proxyUrl', '') || undefined;
  const privacyFirewall = db.getSetting<boolean>('ai.privacyFirewall', true) !== false;
  const fallbackChainIds = db.getSetting<string[]>('ai.fallbackChain', []) ?? [];

  const fallbackConfigs: Array<Omit<ReturnType<typeof resolveAiConfigFromEnv>, 'fallbackProvider' | 'fallbackChain'>> = [];
  for (const fid of fallbackChainIds) {
    const cfg = buildProfileAiConfig(db, fid, { airGapMode, proxyUrl });
    if (cfg) {
      const { fallbackProvider: _fp, fallbackChain: _fc, ...plain } = cfg;
      fallbackConfigs.push(plain);
    }
  }

  const activeProfileId = overrides.profileId || db.getSetting<string>('ai.activeProfileId', '');
  const activeCfg = buildProfileAiConfig(db, activeProfileId, {
    airGapMode,
    proxyUrl,
    fallbackChain: fallbackConfigs
  });

  const savedProvider = db.getSetting<string>('ai.provider');
  const savedModel = db.getSetting<string>('ai.model');
  const savedFastModel = db.getSetting<string>('ai.fastModel');
  const savedBaseUrl = db.getSetting<string>('ai.baseUrl');
  const timeoutSec = db.getSetting<number>('ai.timeoutSec', 90) ?? 90;
  const savedFallbackProvider = db.getSetting<string>('ai.fallbackProvider');
  const savedFallbackModel = db.getSetting<string>('ai.fallbackModel');

  const primaryConfig =
    activeCfg ??
    resolveAiConfigFromEnv({
      ...(savedProvider ? { provider: savedProvider as ReturnType<typeof resolveAiConfigFromEnv>['provider'] } : {}),
      ...(savedModel ? { model: savedModel } : {}),
      ...(savedFastModel ? { fastModel: savedFastModel } : {}),
      ...(savedBaseUrl ? { baseUrl: savedBaseUrl } : {}),
      timeoutMs: timeoutSec * 1000,
      airGapMode,
      proxyUrl,
      privacyFirewall,
      ...(fallbackConfigs.length > 0 ? { fallbackChain: fallbackConfigs } : {}),
      ...(savedFallbackProvider
        ? {
            fallbackProvider: {
              provider: savedFallbackProvider as ReturnType<typeof resolveAiConfigFromEnv>['provider'],
              model: savedFallbackModel ?? savedModel ?? 'gemini-2.5-flash',
              privacyFirewall,
              airGapMode
            }
          }
        : {})
    });

  const primary = new ByokAiClient(primaryConfig);
  const stageRouting =
    db.getSetting<{
      discoveryProfileId?: string;
      verifierProfileId?: string;
      autofixProfileId?: string;
    }>('ai.stageRouting', {}) ?? {};

  const mkStageClient = (pid?: string): ByokAiClient => {
    if (!pid || pid === activeProfileId) return primary;
    const stageCfg = buildProfileAiConfig(db, pid, { airGapMode, proxyUrl, fallbackChain: fallbackConfigs });
    return stageCfg ? new ByokAiClient(stageCfg, primary.budgeter) : primary;
  };

  const discoveryPid = overrides.discoveryProfileId || (overrides.profileId ? undefined : stageRouting.discoveryProfileId);
  const verifierPid = overrides.verifierProfileId || stageRouting.verifierProfileId;
  const autofixPid = overrides.autofixProfileId || stageRouting.autofixProfileId;

  return {
    primary,
    byStage: {
      discovery: mkStageClient(discoveryPid),
      verifier: mkStageClient(verifierPid),
      autofix: mkStageClient(autofixPid)
    }
  };
}

async function runWorker(): Promise<void> {
  if (!parentPort) return;
  const payload = workerData as ScanWorkerPayload;
  const controller = new AbortController();

  const onAbortMsg = (msg: unknown) => {
    if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'abort') {
      if (!controller.signal.aborted) controller.abort();
    }
  };
  parentPort.on('message', onAbortMsg);

  const recorder = getFlightRecorder();
  recorder.setDiskWriteEnabled(false);
  const unsubFlight = recorder.subscribe((entry) => {
    try {
      parentPort?.postMessage({ type: 'flight', entry } satisfies ScanWorkerOutboundMessage);
    } catch {
      // Port may already be closing on abort
    }
  });

  const db = new CodePulseDatabase(payload.dbPath);
  try {
    const aiClients = createWorkerAiClients(db, payload);
    const aiClient = aiClients.primary;
    const modelBadge = `${aiClients.byStage.discovery.config.provider}/${aiClients.byStage.discovery.config.model}`;
    const verifierBadge = `${aiClients.byStage.verifier.config.provider}/${aiClients.byStage.verifier.config.model}`;

    let output: ReviewOutput;
    if (payload.target === 'main_full') {
      const res = await scanMainBranch(db, {
        repoId: payload.repoId,
        repoPath: payload.effectiveRepoPath,
        jobId: payload.jobId,
        mode: payload.mode,
        auditDepth: payload.auditDepth,
        resumeCheckpoint: payload.resumeCheckpoint,
        executeTests: payload.executeTests,
        enableExternalSast: payload.enableExternalSast,
        enableOsv: payload.enableOsv,
        enableRadar: payload.enableRadar,
        includeSeoGeo: payload.includeSeoGeo,
        ...(typeof payload.explicitUserCap === 'number' && payload.explicitUserCap > 0
          ? { explicitUserCap: payload.explicitUserCap }
          : {}),
        aiClient,
        aiClientsByStage: aiClients.byStage,
        signal: controller.signal,
        onProgress: (progress, message) => {
          if (controller.signal.aborted) return;
          parentPort?.postMessage({
            type: 'progress',
            progressEvent: {
              timestamp: new Date().toISOString(),
              jobId: payload.jobId,
              lane: 'main',
              stage: '7-stage',
              progress,
              message
            }
          } satisfies ScanWorkerOutboundMessage);
        }
      });
      output = res.output;
    } else {
      const engine = new CodePulseReviewEngine(db);
      output = await engine.runReview({
        repoId: payload.repoId,
        repoPath: payload.effectiveRepoPath,
        target: payload.target,
        mode: payload.mode,
        auditDepth: payload.auditDepth,
        executeTests: payload.executeTests,
        baseRef: payload.baseRef,
        headRef: payload.headRef,
        prNumber: payload.prNumber,
        prScope: payload.prScope,
        targetCommitSha: payload.targetCommitSha,
        directoryPath: payload.directoryPath,
        enableExternalSast: payload.enableExternalSast,
        enableOsv: payload.enableOsv,
        ...(typeof payload.explicitUserCap === 'number' && payload.explicitUserCap > 0
          ? { explicitUserCap: payload.explicitUserCap }
          : {}),
        aiClient,
        aiClientsByStage: aiClients.byStage,
        signal: controller.signal,
        onEvent: (progressEvent) => {
          if (controller.signal.aborted) return;
          parentPort?.postMessage({
            type: 'progress',
            progressEvent: { ...progressEvent, jobId: payload.jobId }
          } satisfies ScanWorkerOutboundMessage);
        }
      });
    }

    const tokensUsed = aiClient.budgeter.getUsedTokens();
    const costUsd = aiClient.budgeter.estimateCostUsd(aiClient.config.model);
    parentPort.postMessage({
      type: 'done',
      output,
      tokensUsed,
      costUsd,
      modelBadge,
      verifierBadge
    } satisfies ScanWorkerOutboundMessage);
  } catch (err) {
    parentPort.postMessage({
      type: 'error',
      name: (err as Error)?.name || 'Error',
      message: (err as Error)?.message || String(err)
    } satisfies ScanWorkerOutboundMessage);
  } finally {
    unsubFlight();
    await shutdownSmtSolver().catch(() => undefined);
    parentPort.off('message', onAbortMsg);
    parentPort.close();
    db.close();
  }
}

void runWorker();
