import {
  ByokAiClient,
  CodePulseDatabase,
  resolveAiConfigFromEnv
} from '@codepulse-oss/core';

export function buildProfileAiConfigForQueue(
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

export function createAiClientsFromSettings(
  db: CodePulseDatabase,
  jobOverrides?: {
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
    const cfg = buildProfileAiConfigForQueue(db, fid, { airGapMode, proxyUrl });
    if (cfg) {
      const { fallbackProvider: _fp, fallbackChain: _fc, ...plain } = cfg;
      fallbackConfigs.push(plain);
    }
  }

  const activeProfileId = jobOverrides?.profileId || db.getSetting<string>('ai.activeProfileId', '');
  const activeCfg = buildProfileAiConfigForQueue(db, activeProfileId, {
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
    const stageCfg = buildProfileAiConfigForQueue(db, pid, { airGapMode, proxyUrl, fallbackChain: fallbackConfigs });
    return stageCfg ? new ByokAiClient(stageCfg, primary.budgeter) : primary;
  };

  const discoveryPid = jobOverrides?.discoveryProfileId || (jobOverrides?.profileId ? undefined : stageRouting.discoveryProfileId);
  const verifierPid = jobOverrides?.verifierProfileId || stageRouting.verifierProfileId;
  const autofixPid = jobOverrides?.autofixProfileId || stageRouting.autofixProfileId;

  return {
    primary,
    byStage: {
      discovery: mkStageClient(discoveryPid),
      verifier: mkStageClient(verifierPid),
      autofix: mkStageClient(autofixPid)
    }
  };
}
