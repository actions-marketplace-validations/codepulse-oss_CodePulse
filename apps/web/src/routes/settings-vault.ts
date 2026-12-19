import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyRateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import fastifyWebsocket from '@fastify/websocket';
import {
  ByokAiClient,
  COMPLIANCE_PACKS,
  CURATED_AI_MODELS,
  CodePulseDatabase,
  DEFAULT_MODELS_BY_PROVIDER,
  GitAdapter,
  TreeSitterGraphIndexer,
  addIgnoredPattern,
  analyzeDeadCodeAndUnusedDeps,
  applyAstGrepFix,
  auditSupplyChainTrust,
  buildGuidedWalkthrough,
  buildStandaloneHtmlReport,
  computeHotspotMatrix,
  computePulseScore,
  computeWeightedPageRank,
  createPreFixSnapshot,
  detectArchitectureLayerViolations,
  PROVIDER_REGISTRY,
  discoverModels,
  discoverProviderModels,
  estimateScanBudget,
  getRegisteredProvidersSorted,
  resolveCanonicalProviderId,
  resolveProviderDescriptor,
  searchProvidersAndModels,
  estimateScanPreFlight,
  explainFindingLikeImNew,
  fetchOfficialCveRecord,
  generateProjectDocs,
  generateProjectSbom,
  getFlightRecorder,
  probeHardwareCapabilities,
  generateSeoGeoAssetsForRepo,
  generateSmartContextPack,
  generateUnitTestsForTarget,
  getRepoHookStatus,
  getSymbolCallHierarchy,
  installGitHooks,
  isInsideFsDir,
  isSameFsPath,
  loadAstGrepRules,
  loadCachedProjectDocs,
  loadCodePulseRepoConfig,
  loadFeedbackMemory,
  maskSecrets,
  persistEnvVariables,
  rankComplexityHotspots,
  readCodePulseIgnore,
  removeBaselineSuppression,
  removeIgnoredPattern,
  renderExecutiveAuditHtml,
  renderRepoPageRankMap,
  renderReviewMarkdown,
  renderSarifReport,
  resolveAiConfigFromEnv,
  restorePreFixSnapshot,
  revalidateFindings,
  runAstGrepRulesOnFile,
  runCommand,
  runControlledAutoFix,
  runCrossLayerDriftRadar,
  runLiveRuntimeAccessibilityAndSeoAudit,
  saveMarkdownReport,
  scanGitHistoryForSecrets,
  scanSecretsWithRegistry,
  scanSeoAndGeo,
  testAstGrepPatternOnRepo,
  uninstallGitHooks,
  upsertBaselineSuppression,
  verifyTeamBaseline,
  writeCodePulseIgnore,
  writeFileAtomic,
  type AiProfileRecord,
  type AiProviderConfig,
  type AiProviderKind,
  type CompliancePackId,
  type ReviewMode,
  type ReviewTarget
} from '@codepulse-oss/core';
import type { Octokit } from '@octokit/rest';
import {
  GitHubRepoPoller,
  answerNaturalLanguagePrQuestion,
  babysitPrThreads,
  autoResolveRevalidatedThreads,
  buildEditablePrFeedbackDraft,
  buildGitHubAppManifest,
  checkGitHubRepoOwnership,
  diagnoseFailedPrChecks,
  computePrReviewMetrics,
  createOctokitClient,
  createWebhookRouter,
  describeGitHubCommentIdentity,
  detectStackedPrChains,
  ensureManagedRepoClone,
  exchangeGitHubAppManifestCode,
  fetchPublicPrMetadata,
  forkFixAndOpenContributionPr,
  listAccessibleBitbucketRepos,
  listAccessibleGitHubRepos,
  listAccessibleGitLabProjects,
  listOpenPullRequests,
  listWorkingTreeChanges,
  parsePublicRepoInput,
  persistGitHubAppCredentialsToEnv,
  pollGitHubDeviceFlow,
  publishPrReview,
  pushGuardedCommitFixToPrBranch,
  renderGitHubManifestRedirectHtml,
  resolveGitHubAuth,
  startGitHubDeviceFlow,
  submitHumanReviewedPrFeedback,
  verifyGitHubWebhookSignature,
  type PrEventTrigger
} from '@codepulse-oss/github';
import {
  JobQueueManager,
  detectInstalledPlatforms,
  handleMcpHttpRequest,
  installAgentBridges,
  type AgentPlatform
} from '@codepulse-oss/mcp';
import { safeResolveInside } from '@codepulse-oss/core';

import { getProviderKeyEnv, maskSecretTail, type DesktopPreferences, type WebServerContext } from './context.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function registerSettingsVaultRoutes(
  app: FastifyInstance,
  ctx: WebServerContext,
  automationHandles: { watchCount: () => number; sweepCount: () => number; hasWatcher: (id: string) => boolean; hasSweep: (id: string) => boolean }
): void {
  const {
    db,
    queue,
    options,
    appVer,
    envPath,
    reposCacheRoot,
    pendingPrNotices,
    resolveHttpWorkspacePath,
    resolveRepoOctokit,
    resolveActiveAiConfig,
    persistSecretsRecord,
    profileEnvPrefix,
    sanitizeProfileForApi,
    broadcastWsPayload,
    trackBackgroundTask,
    handlePrEventTrigger,
    refreshPoller,
    pollNow,
    setPollIntervalSeconds,
    getPollIntervalSeconds,
    isPollerActive,
    applyRepoAutomationRuntime,
    stopAllRepoAutomation,
    isServerClosing
  } = ctx;
  // --- Output Rules & Settings ---
  app.get('/api/output-rules/:repoId', async (request) => {
    const { repoId } = request.params as { repoId: string };
    return { rule: db.getOutputRuleForRepo(repoId === 'default' ? null : repoId) };
  });

  app.put('/api/output-rules/:repoId', async (request) => {
    const { repoId } = request.params as { repoId: string };
    const body = (request.body ?? {}) as {
      exportDir: string;
      filenameTemplate?: string;
      autoSave?: boolean;
      postGithubComments?: boolean;
      commentPolicy?: 'fresh_per_commit' | 'update_summary';
      minSeverity?: 'critical' | 'high' | 'medium' | 'low';
    };
    const normalizedRepoId = repoId === 'default' ? null : repoId;
    const rule = db.upsertOutputRule({
      id: `rule-${normalizedRepoId ?? 'default'}`,
      repoId: normalizedRepoId,
      exportDir: body.exportDir || './reports',
      filenameTemplate: body.filenameTemplate || '{repo}-{branch}-{date}-{mode}.md',
      autoSave: Boolean(body.autoSave),
      postGithubComments: body.postGithubComments ?? true,
      commentPolicy: body.commentPolicy ?? 'update_summary',
      minSeverity: body.minSeverity ?? 'low'
    });
    return { rule };
  });

  // maskSecretTail imported from ./context.js

  const SUPPORTED_LOCALES = new Set(['en', 'es', 'ar', 'fr', 'de', 'zh', 'ja', 'pt', 'ko']);
  const SUPPORTED_THEMES = new Set([
    'obsidian',
    'slate',
    'nord',
    'tokyo',
    'emerald',
    'rose',
    'dracula',
    'amber',
    'light',
    'paper',
    'pink',
    'blush',
    'catppuccin',
    'gruvbox',
    'synthwave',
    'ocean',
    'forest',
    'crimson',
    'solarized',
    'contrast'
  ]);
  const SUPPORTED_PACKS = new Set<CompliancePackId>(['owasp-asvs', 'pci-dss', 'hipaa', 'nca-ecc-gdpr']);

  app.get('/api/settings', async () => {
    const cfg = resolveActiveAiConfig();
    const ghToken = process.env.GITHUB_TOKEN;
    const desktopPrefs = options.desktopBridge?.getDesktopPrefs
      ? await options.desktopBridge.getDesktopPrefs().catch(() => null)
      : null;
    const savedLang = desktopPrefs?.language ?? db.getSetting<string>('ui.language') ?? 'en';
    const savedTheme = desktopPrefs?.theme ?? db.getSetting<string>('ui.theme') ?? 'obsidian';
    const airGapMode = db.getSetting<boolean>('network.airGapMode', false) === true;
    const appSlug = db.getSetting<string>('github.appSlug') || process.env.GITHUB_APP_SLUG || 'codepulsebot';
    const botBrokerUrl = db.getSetting<string>('github.botBrokerUrl', process.env.CODEPULSE_BOT_BROKER_URL || '') ?? '';
    const ghIdentity = await describeGitHubCommentIdentity({ appSlug, botBrokerUrl, airGapMode });
    const profiles = (db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? []).map(sanitizeProfileForApi);

    return {
      provider: cfg.provider,
      model: cfg.model,
      fastModel: cfg.fastModel ?? '',
      baseUrl: cfg.baseUrl ?? '',
      activeProfileId: db.getSetting<string>('ai.activeProfileId', ''),
      profiles,
      defaultModels: DEFAULT_MODELS_BY_PROVIDER,
      pollinationsPrivacyAcknowledged: db.getSetting<boolean>('ai.pollinationsAck', false) === true,
      language: SUPPORTED_LOCALES.has(savedLang) ? savedLang : 'en',
      theme: SUPPORTED_THEMES.has(savedTheme) ? savedTheme : 'obsidian',
      uiScale: db.getSetting<number>('ui.scale', 1) ?? 1,
      uiDensity: db.getSetting<'cozy' | 'compact'>('ui.density', 'cozy') ?? 'cozy',
      confirmClearScans: db.getSetting<boolean>('ui.confirmClearScans', true) !== false,
      autoSwitchFindings: db.getSetting<boolean>('ui.autoSwitchFindings', false) === true,
      defaultExportFormat: db.getSetting<'md' | 'html' | 'pdf' | 'sarif'>('ui.defaultExportFormat', 'html') ?? 'html',
      reducedMotion: db.getSetting<boolean>('ui.reducedMotion', false) === true,
      diffFontSize: db.getSetting<number>('diff.fontSize', 13) ?? 13,
      diffTabSize: db.getSetting<number>('diff.tabSize', 2) ?? 2,
      diffWordWrap: db.getSetting<boolean>('diff.wordWrap', false) === true,
      diffContextLines: db.getSetting<number>('diff.contextLines', 4) ?? 4,
      diffDefaultMode: db.getSetting<'split' | 'unified'>('diff.defaultMode', 'split') ?? 'split',
      autoExpandHighFindings: db.getSetting<boolean>('diff.autoExpandHigh', false) === true,
      collapseLowFindings: db.getSetting<boolean>('diff.collapseLow', true) !== false,
      maxFileKb: db.getSetting<number>('scan.maxFileKb', 512) ?? 512,
      autoCleanTempClones: db.getSetting<boolean>('repos.autoCleanTemp', true) !== false,
      proxyUrl: db.getSetting<string>('network.proxyUrl', '') ?? '',
      aiTimeoutSec: db.getSetting<number>('ai.timeoutSec', 90) ?? 90,
      airGapMode: db.getSetting<boolean>('network.airGapMode', false) === true,
      hwAccel: desktopPrefs?.hwAccel ?? (db.getSetting<boolean>('desktop.hwAccel', true) !== false),
      concurrency: queue.concurrency,
      hasApiKey: Boolean(cfg.apiKey && cfg.apiKey.length > 0),
      maskedKey: maskSecretTail(cfg.apiKey),
      hasGithubToken: Boolean(ghToken && ghToken.length > 0),
      maskedGithubToken: maskSecretTail(ghToken),
      hasGithubApp: Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY),
      githubAppSlug: appSlug,
      githubAuthMode: ghIdentity.githubAuthMode,
      githubBotSlug: ghIdentity.githubBotSlug,
      githubPostsAs: ghIdentity.postsAsLabel,
      githubIsBotIdentity: ghIdentity.isBotIdentity,
      botBrokerUrl,
      hasGitlabToken: Boolean(process.env.GITLAB_TOKEN),
      gitlabBaseUrl: process.env.GITLAB_BASE_URL || db.getSetting<string>('gitHosting.gitlabBaseUrl') || 'https://gitlab.com',
      hasBitbucketToken: Boolean(process.env.BITBUCKET_TOKEN),
      bitbucketBaseUrl: process.env.BITBUCKET_BASE_URL || db.getSetting<string>('gitHosting.bitbucketBaseUrl') || 'https://api.bitbucket.org/2.0',
      hasAzureDevOpsToken: Boolean(process.env.AZURE_DEVOPS_TOKEN),
      azureDevOpsBaseUrl: process.env.AZURE_DEVOPS_BASE_URL || db.getSetting<string>('gitHosting.azureDevOpsBaseUrl') || 'https://dev.azure.com',
      hasGiteaToken: Boolean(process.env.GITEA_TOKEN),
      giteaBaseUrl: process.env.GITEA_BASE_URL || db.getSetting<string>('gitHosting.giteaBaseUrl') || 'https://codeberg.org',
      stageRouting: db.getSetting<{ discoveryProfileId?: string; verifierProfileId?: string; autofixProfileId?: string }>('ai.stageRouting', {}) ?? {},
      fallbackChain: db.getSetting<string[]>('ai.fallbackChain', []) ?? [],
      soundFx: db.getSetting<{
        enabled?: boolean;
        desktopNotifications?: boolean;
        preset?: string;
        volume?: number;
        focusGuard?: boolean;
        muteTourClicks?: boolean;
        events?: Record<string, boolean>;
        popupEvents?: Record<string, boolean>;
      }>('ui.soundFx', {
        enabled: true,
        desktopNotifications: true,
        preset: 'chime',
        volume: 65,
        focusGuard: false,
        events: { started: true, done: true, issue: true, error: true, pr_detected: true, autofix_ready: true, tour: true },
        popupEvents: { started: false, done: true, issue: true, error: true, pr_detected: true, autofix_ready: true }
      }),
      shortcuts: db.getSetting<Record<string, string>>('ui.shortcuts', {}) ?? {},
      sidebarAccordions: db.getSetting<Record<string, boolean>>('ui.sidebarAccordions', {}) ?? {},
      compliancePacks: db.getSetting<CompliancePackId[]>('audit.compliancePacks', []) ?? [],
      availableCompliancePacks: COMPLIANCE_PACKS,
      starPromptDismissed: db.getSetting<boolean>('ui.starPromptDismissed', false) === true,
      lastLaunchedVersion: db.getSetting<string>('ui.lastLaunchedVersion', '') ?? '',
      pollSeconds: getPollIntervalSeconds(),
      pollerActive: isPollerActive(),
      autoScanOpenPrsOnPoll: db.getSetting<boolean>('github.autoScanOpenPrsOnPoll', false) === true,
      autofixDefault: db.getSetting<boolean>('scan.autofixDefault', process.env.CODEPULSE_AUTOFIX_ENABLED === 'true') ?? false,
      enableOsv: db.getSetting<boolean>('scan.enableOsv', true) !== false,
      enableRadar: db.getSetting<boolean>('scan.enableRadar', true) !== false,
      includeSeoGeo: db.getSetting<boolean>('scan.includeSeoGeo', true) !== false,
      privacyFirewall: db.getSetting<boolean>('ai.privacyFirewall', true) !== false,
      fallbackProvider: db.getSetting<string>('ai.fallbackProvider') ?? '',
      fallbackModel: db.getSetting<string>('ai.fallbackModel') ?? '',
      tokenBudgetWarnUsd: db.getSetting<number>('ai.tokenBudgetWarnUsd', 2),
      maxTokensPerJob: db.getSetting<number>('ai.maxTokensPerJob') ?? 0,
      telemetryOptIn: queue.telemetry.isOptedIn(),
      consentCompleted: queue.telemetry.hasCompletedConsent(),
      onboardingState: db.getSetting('onboarding.state', {
        completed: queue.telemetry.hasCompletedConsent(),
        deferred: false,
        currentStep: 0,
        steps: { ai: 'pending', github: 'pending', target: 'pending', privacy: 'pending', tour: 'pending' }
      }),
      closeAction: desktopPrefs?.closeAction ?? db.getSetting<'tray' | 'quit'>('desktop.closeAction', 'tray') ?? 'tray',
      openAtLogin: desktopPrefs?.openAtLogin ?? db.getSetting<boolean>('desktop.openAtLogin', false) ?? false,
      checkUpdatesOnStartup:
        desktopPrefs?.checkUpdatesOnStartup ?? db.getSetting<boolean>('desktop.checkUpdatesOnStartup', true) !== false,
      autoDownloadUpdates:
        desktopPrefs?.autoDownloadUpdates ?? db.getSetting<boolean>('desktop.autoDownloadUpdates', false) === true,
      muteNotifications:
        desktopPrefs?.muteNotifications ?? db.getSetting<boolean>('desktop.muteNotifications', false) === true
    };
  });

  app.put('/api/settings', async (request) => {
    const body = (request.body ?? {}) as {
      provider?: AiProviderKind;
      model?: string;
      baseUrl?: string;
      apiKey?: string;
      language?: string;
      theme?: string;
      uiScale?: number;
      uiDensity?: 'cozy' | 'compact';
      confirmClearScans?: boolean;
      autoSwitchFindings?: boolean;
      defaultExportFormat?: 'md' | 'html' | 'pdf' | 'sarif';
      reducedMotion?: boolean;
      diffFontSize?: number;
      diffTabSize?: number;
      diffWordWrap?: boolean;
      diffContextLines?: number;
      diffDefaultMode?: 'split' | 'unified';
      autoExpandHighFindings?: boolean;
      collapseLowFindings?: boolean;
      maxFileKb?: number;
      autoCleanTempClones?: boolean;
      proxyUrl?: string;
      aiTimeoutSec?: number;
      airGapMode?: boolean;
      hwAccel?: boolean;
      pollinationsPrivacyAcknowledged?: boolean;
      concurrency?: number;
      pollSeconds?: number;
      autoScanOpenPrsOnPoll?: boolean;
      botBrokerUrl?: string;
      autofixDefault?: boolean;
      enableOsv?: boolean;
      enableRadar?: boolean;
      includeSeoGeo?: boolean;
      privacyFirewall?: boolean;
      fallbackProvider?: string;
      fallbackModel?: string;
      tokenBudgetWarnUsd?: number;
      maxTokensPerJob?: number;
      telemetryOptIn?: boolean;
      consentCompleted?: boolean;
      onboardingState?: {
        completed?: boolean;
        deferred?: boolean;
        currentStep?: number;
        steps?: Record<string, string>;
      };
      compliancePacks?: string[];
      starPromptDismissed?: boolean;
      lastLaunchedVersion?: string;
      gitlabBaseUrl?: string;
      bitbucketBaseUrl?: string;
      azureDevOpsBaseUrl?: string;
      giteaBaseUrl?: string;
      stageRouting?: {
        discoveryProfileId?: string;
        verifierProfileId?: string;
        autofixProfileId?: string;
      };
      fallbackChain?: string[];
      soundFx?: {
        enabled?: boolean;
        desktopNotifications?: boolean;
        preset?: string;
        volume?: number;
        focusGuard?: boolean;
        muteTourClicks?: boolean;
        events?: Record<string, boolean>;
        popupEvents?: Record<string, boolean>;
      };
      shortcuts?: Record<string, string>;
      sidebarAccordions?: Record<string, boolean>;
      closeAction?: 'tray' | 'quit';
      openAtLogin?: boolean;
      checkUpdatesOnStartup?: boolean;
      autoDownloadUpdates?: boolean;
      muteNotifications?: boolean;
    };
    if (body.provider) db.setSetting('ai.provider', body.provider);
    if (body.model) db.setSetting('ai.model', body.model);
    if (body.baseUrl !== undefined) db.setSetting('ai.baseUrl', body.baseUrl);
    if (body.gitlabBaseUrl !== undefined) db.setSetting('gitHosting.gitlabBaseUrl', body.gitlabBaseUrl);
    if (body.bitbucketBaseUrl !== undefined) db.setSetting('gitHosting.bitbucketBaseUrl', body.bitbucketBaseUrl);
    if (body.azureDevOpsBaseUrl !== undefined) db.setSetting('gitHosting.azureDevOpsBaseUrl', body.azureDevOpsBaseUrl);
    if (body.giteaBaseUrl !== undefined) db.setSetting('gitHosting.giteaBaseUrl', body.giteaBaseUrl);
    if (body.stageRouting && typeof body.stageRouting === 'object') {
      db.setSetting('ai.stageRouting', {
        discoveryProfileId: String(body.stageRouting.discoveryProfileId || '').slice(0, 80),
        verifierProfileId: String(body.stageRouting.verifierProfileId || '').slice(0, 80),
        autofixProfileId: String(body.stageRouting.autofixProfileId || '').slice(0, 80)
      });
    }
    if (Array.isArray(body.fallbackChain)) {
      db.setSetting(
        'ai.fallbackChain',
        body.fallbackChain.map((id) => String(id).trim()).filter(Boolean).slice(0, 8)
      );
    }
    if (body.soundFx && typeof body.soundFx === 'object') {
      db.setSetting('ui.soundFx', body.soundFx);
      if (body.soundFx.desktopNotifications !== undefined) {
        db.setSetting('desktop.muteNotifications', !body.soundFx.desktopNotifications);
      }
    }
    if (body.shortcuts && typeof body.shortcuts === 'object') {
      const cleanShortcuts: Record<string, string> = {};
      for (const [k, v] of Object.entries(body.shortcuts)) {
        if (typeof v === 'string' && v.trim()) {
          cleanShortcuts[String(k).slice(0, 40)] = v.trim().slice(0, 32);
        }
      }
      db.setSetting('ui.shortcuts', cleanShortcuts);
    }
    if (body.sidebarAccordions && typeof body.sidebarAccordions === 'object') {
      const prevAcc = db.getSetting<Record<string, boolean>>('ui.sidebarAccordions', {}) ?? {};
      const nextAcc: Record<string, boolean> = { ...prevAcc };
      for (const [k, v] of Object.entries(body.sidebarAccordions)) {
        nextAcc[String(k).slice(0, 60)] = Boolean(v);
      }
      db.setSetting('ui.sidebarAccordions', nextAcc);
    }
    if (typeof body.uiScale === 'number' && body.uiScale >= 0.85 && body.uiScale <= 1.25) {
      db.setSetting('ui.scale', Number(body.uiScale.toFixed(2)));
    }
    if (body.uiDensity === 'cozy' || body.uiDensity === 'compact') {
      db.setSetting('ui.density', body.uiDensity);
    }
    if (body.confirmClearScans !== undefined) db.setSetting('ui.confirmClearScans', Boolean(body.confirmClearScans));
    if (body.autoSwitchFindings !== undefined) db.setSetting('ui.autoSwitchFindings', Boolean(body.autoSwitchFindings));
    if (body.defaultExportFormat === 'md' || body.defaultExportFormat === 'html' || body.defaultExportFormat === 'pdf' || body.defaultExportFormat === 'sarif') {
      db.setSetting('ui.defaultExportFormat', body.defaultExportFormat);
    }
    if (body.reducedMotion !== undefined) db.setSetting('ui.reducedMotion', Boolean(body.reducedMotion));
    if (typeof body.diffFontSize === 'number' && body.diffFontSize >= 10 && body.diffFontSize <= 22) {
      db.setSetting('diff.fontSize', Math.round(body.diffFontSize));
    }
    if (typeof body.diffTabSize === 'number' && (body.diffTabSize === 2 || body.diffTabSize === 4 || body.diffTabSize === 8)) {
      db.setSetting('diff.tabSize', body.diffTabSize);
    }
    if (body.diffWordWrap !== undefined) db.setSetting('diff.wordWrap', Boolean(body.diffWordWrap));
    if (typeof body.diffContextLines === 'number' && body.diffContextLines >= 1 && body.diffContextLines <= 20) {
      db.setSetting('diff.contextLines', Math.round(body.diffContextLines));
    }
    if (body.diffDefaultMode === 'split' || body.diffDefaultMode === 'unified') {
      db.setSetting('diff.defaultMode', body.diffDefaultMode);
    }
    if (body.autoExpandHighFindings !== undefined) {
      db.setSetting('diff.autoExpandHigh', Boolean(body.autoExpandHighFindings));
    }
    if (body.collapseLowFindings !== undefined) {
      db.setSetting('diff.collapseLow', Boolean(body.collapseLowFindings));
    }
    if (typeof body.maxFileKb === 'number' && body.maxFileKb >= 64 && body.maxFileKb <= 10240) {
      db.setSetting('scan.maxFileKb', Math.round(body.maxFileKb));
    }
    if (body.autoCleanTempClones !== undefined) {
      db.setSetting('repos.autoCleanTemp', Boolean(body.autoCleanTempClones));
    }
    if (body.proxyUrl !== undefined) {
      const cleanProxy = String(body.proxyUrl || '').trim();
      if (!cleanProxy || /^https?:\/\/|^socks5?:\/\//i.test(cleanProxy)) {
        db.setSetting('network.proxyUrl', cleanProxy);
      }
    }
    if (typeof body.aiTimeoutSec === 'number' && body.aiTimeoutSec >= 10 && body.aiTimeoutSec <= 300) {
      db.setSetting('ai.timeoutSec', Math.round(body.aiTimeoutSec));
    }
    if (body.airGapMode !== undefined) {
      db.setSetting('network.airGapMode', Boolean(body.airGapMode));
    }
    if (body.pollinationsPrivacyAcknowledged !== undefined) {
      db.setSetting('ai.pollinationsAck', Boolean(body.pollinationsPrivacyAcknowledged));
    }
    if (Array.isArray(body.compliancePacks)) {
      const cleanPacks = body.compliancePacks.filter((p): p is CompliancePackId =>
        SUPPORTED_PACKS.has(p as CompliancePackId)
      );
      db.setSetting('audit.compliancePacks', cleanPacks);
    }
    if (body.starPromptDismissed !== undefined) {
      db.setSetting('ui.starPromptDismissed', Boolean(body.starPromptDismissed));
    }
    if (typeof body.lastLaunchedVersion === 'string') {
      db.setSetting('ui.lastLaunchedVersion', body.lastLaunchedVersion.replace(/^v/i, '').trim().slice(0, 32));
    }
    if (body.language && SUPPORTED_LOCALES.has(body.language)) {
      db.setSetting('ui.language', body.language);
    }
    if (body.theme && SUPPORTED_THEMES.has(body.theme)) {
      db.setSetting('ui.theme', body.theme);
    }
    if (typeof body.concurrency === 'number') {
      queue.setConcurrency(body.concurrency);
    }
    if (typeof body.pollSeconds === 'number' && body.pollSeconds >= 0 && body.pollSeconds <= 3600) {
      setPollIntervalSeconds(Math.round(body.pollSeconds));
      db.setSetting('github.pollSeconds', getPollIntervalSeconds());
      void refreshPoller().catch(() => undefined);
    }
    if (body.autoScanOpenPrsOnPoll !== undefined) {
      db.setSetting('github.autoScanOpenPrsOnPoll', Boolean(body.autoScanOpenPrsOnPoll));
    }
    if (body.botBrokerUrl !== undefined) {
      const cleanBroker = String(body.botBrokerUrl || '').trim();
      if (!cleanBroker || /^https?:\/\//i.test(cleanBroker)) {
        db.setSetting('github.botBrokerUrl', cleanBroker);
        process.env.CODEPULSE_BOT_BROKER_URL = cleanBroker;
        await persistSecretsRecord({ CODEPULSE_BOT_BROKER_URL: cleanBroker }).catch(() => undefined);
      }
    }
    if (body.autofixDefault !== undefined) db.setSetting('scan.autofixDefault', Boolean(body.autofixDefault));
    if (body.enableOsv !== undefined) db.setSetting('scan.enableOsv', Boolean(body.enableOsv));
    if (body.enableRadar !== undefined) db.setSetting('scan.enableRadar', Boolean(body.enableRadar));
    if (body.includeSeoGeo !== undefined) db.setSetting('scan.includeSeoGeo', Boolean(body.includeSeoGeo));
    if (body.privacyFirewall !== undefined) db.setSetting('ai.privacyFirewall', Boolean(body.privacyFirewall));
    if (body.fallbackProvider !== undefined) db.setSetting('ai.fallbackProvider', body.fallbackProvider);
    if (body.fallbackModel !== undefined) db.setSetting('ai.fallbackModel', body.fallbackModel);
    if (typeof body.tokenBudgetWarnUsd === 'number') db.setSetting('ai.tokenBudgetWarnUsd', body.tokenBudgetWarnUsd);
    if (typeof body.maxTokensPerJob === 'number' && body.maxTokensPerJob >= 0) {
      db.setSetting('ai.maxTokensPerJob', Math.round(body.maxTokensPerJob));
    }
    if (body.telemetryOptIn !== undefined) queue.telemetry.setOptIn(Boolean(body.telemetryOptIn));
    if (body.consentCompleted !== undefined) queue.telemetry.setConsentCompleted(Boolean(body.consentCompleted));
    if (body.onboardingState && typeof body.onboardingState === 'object') {
      const prev = db.getSetting<Record<string, unknown>>('onboarding.state') ?? {
        completed: queue.telemetry.hasCompletedConsent(),
        deferred: false,
        currentStep: 0,
        steps: { ai: 'pending', github: 'pending', target: 'pending', privacy: 'pending', tour: 'pending' }
      };
      const merged = {
        ...prev,
        ...body.onboardingState,
        steps: {
          ...((prev.steps as Record<string, string> | undefined) ?? {}),
          ...(body.onboardingState.steps ?? {})
        }
      };
      db.setSetting('onboarding.state', merged);
      if (merged.completed === true) {
        queue.telemetry.setConsentCompleted(true);
        if (!process.env.NODE_TEST_CONTEXT && process.env.CODEPULSE_DISABLE_TELEMETRY !== '1') {
          void queue.telemetry.sendHeartbeatOncePerDay(appVer).catch(() => undefined);
        }
      }
    }

    const desktopPatch: Partial<DesktopPreferences> = {};
    if (body.closeAction === 'tray' || body.closeAction === 'quit') {
      db.setSetting('desktop.closeAction', body.closeAction);
      desktopPatch.closeAction = body.closeAction;
    }
    if (body.openAtLogin !== undefined) {
      db.setSetting('desktop.openAtLogin', Boolean(body.openAtLogin));
      desktopPatch.openAtLogin = Boolean(body.openAtLogin);
    }
    if (body.muteNotifications !== undefined) {
      db.setSetting('desktop.muteNotifications', Boolean(body.muteNotifications));
      desktopPatch.muteNotifications = Boolean(body.muteNotifications);
    }
    if (body.checkUpdatesOnStartup !== undefined) {
      db.setSetting('desktop.checkUpdatesOnStartup', Boolean(body.checkUpdatesOnStartup));
      desktopPatch.checkUpdatesOnStartup = Boolean(body.checkUpdatesOnStartup);
    }
    if (body.autoDownloadUpdates !== undefined) {
      db.setSetting('desktop.autoDownloadUpdates', Boolean(body.autoDownloadUpdates));
      desktopPatch.autoDownloadUpdates = Boolean(body.autoDownloadUpdates);
    }
    if (body.hwAccel !== undefined) {
      db.setSetting('desktop.hwAccel', Boolean(body.hwAccel));
      desktopPatch.hwAccel = Boolean(body.hwAccel);
    }
    if (body.language && SUPPORTED_LOCALES.has(body.language)) {
      desktopPatch.language = body.language;
    }
    if (body.theme && SUPPORTED_THEMES.has(body.theme)) {
      desktopPatch.theme = body.theme;
    }
    if (Object.keys(desktopPatch).length > 0 && options.desktopBridge?.setDesktopPrefs) {
      await options.desktopBridge.setDesktopPrefs(desktopPatch).catch(() => undefined);
    }

    if (body.apiKey && body.apiKey.trim()) {
      const activeProvider =
        body.provider ??
        db.getSetting<AiProviderKind>('ai.provider') ??
        (process.env.CODEPULSE_AI_PROVIDER as AiProviderKind) ??
        'gemini';
      const trimmedKey = body.apiKey.trim();
      await persistSecretsRecord({
        CODEPULSE_AI_PROVIDER: activeProvider,
        CODEPULSE_AI_API_KEY: trimmedKey,
        [getProviderKeyEnv(activeProvider)]: trimmedKey
      }).catch(() => undefined);
    }
    return {
      ok: true,
      language: db.getSetting<string>('ui.language') ?? 'en',
      theme: db.getSetting<string>('ui.theme') ?? 'obsidian',
      concurrency: queue.concurrency,
      autoScanOpenPrsOnPoll: db.getSetting<boolean>('github.autoScanOpenPrsOnPoll', false) === true,
      telemetryOptIn: queue.telemetry.isOptedIn()
    };
  });

  /**
   * In-App Key Vault: persist Single AI API Key and/or GITHUB_TOKEN locally into `.env`
   * (userData/.env in Desktop) ONLY — never written to SQLite or git, and strictly masked on GET.
   */
  app.post('/api/settings/secrets', async (request) => {
    const body = (request.body ?? {}) as {
      provider?: AiProviderKind;
      model?: string;
      baseUrl?: string;
      apiKey?: string;
      githubToken?: string;
      githubAppId?: string;
      githubAppPrivateKey?: string;
      githubWebhookSecret?: string;
      githubAppSlug?: string;
      gitlabToken?: string;
      gitlabBaseUrl?: string;
      bitbucketToken?: string;
      bitbucketUsername?: string;
      bitbucketBaseUrl?: string;
      azureDevOpsToken?: string;
      azureDevOpsBaseUrl?: string;
      giteaToken?: string;
      giteaBaseUrl?: string;
      gitlabWebhookSecret?: string;
      bitbucketWebhookSecret?: string;
      azureDevOpsWebhookSecret?: string;
      giteaWebhookSecret?: string;
    };

    if (body.provider) db.setSetting('ai.provider', body.provider);
    if (body.model) db.setSetting('ai.model', body.model);
    if (body.baseUrl !== undefined) db.setSetting('ai.baseUrl', body.baseUrl);
    if (body.gitlabBaseUrl !== undefined) db.setSetting('gitHosting.gitlabBaseUrl', body.gitlabBaseUrl);
    if (body.bitbucketBaseUrl !== undefined) db.setSetting('gitHosting.bitbucketBaseUrl', body.bitbucketBaseUrl);
    if (body.azureDevOpsBaseUrl !== undefined) db.setSetting('gitHosting.azureDevOpsBaseUrl', body.azureDevOpsBaseUrl);
    if (body.giteaBaseUrl !== undefined) db.setSetting('gitHosting.giteaBaseUrl', body.giteaBaseUrl);

    const activeProvider =
      body.provider ?? db.getSetting<AiProviderKind>('ai.provider') ?? (process.env.CODEPULSE_AI_PROVIDER as AiProviderKind) ?? 'gemini';

    const envUpdates: Record<string, string | undefined> = {};
    if (body.provider) envUpdates.CODEPULSE_AI_PROVIDER = body.provider;
    if (body.model) envUpdates.CODEPULSE_AI_MODEL = body.model;
    if (body.baseUrl !== undefined && body.baseUrl !== '') envUpdates.CODEPULSE_AI_BASE_URL = body.baseUrl;

    if (body.apiKey && body.apiKey.trim()) {
      const trimmedKey = body.apiKey.trim();
      const targetEnv = getProviderKeyEnv(activeProvider);
      envUpdates[targetEnv] = trimmedKey;
      envUpdates.CODEPULSE_AI_API_KEY = trimmedKey;
    } else if (body.provider) {
      const prevProvider = db.getSetting<string>('ai.provider', '');
      const targetEnv = getProviderKeyEnv(activeProvider);
      const existingForTarget = targetEnv !== 'CODEPULSE_AI_API_KEY' ? process.env[targetEnv] : undefined;
      if (existingForTarget && existingForTarget.trim()) {
        envUpdates.CODEPULSE_AI_API_KEY = existingForTarget.trim();
      } else if (resolveCanonicalProviderId(prevProvider || '') !== resolveCanonicalProviderId(activeProvider) || activeProvider === 'pollinations-free') {
        envUpdates.CODEPULSE_AI_API_KEY = '';
      }
    }

    if (body.githubToken && body.githubToken.trim()) {
      envUpdates.GITHUB_TOKEN = body.githubToken.trim();
    }
    if (body.githubAppId && body.githubAppId.trim()) {
      envUpdates.GITHUB_APP_ID = body.githubAppId.trim();
    }
    if (body.githubAppPrivateKey && body.githubAppPrivateKey.trim()) {
      envUpdates.GITHUB_APP_PRIVATE_KEY = body.githubAppPrivateKey.trim().replace(/\r?\n/g, '\\n');
    }
    if (body.githubWebhookSecret && body.githubWebhookSecret.trim()) {
      envUpdates.GITHUB_WEBHOOK_SECRET = body.githubWebhookSecret.trim();
    }
    if (body.githubAppSlug && body.githubAppSlug.trim()) {
      const cleanSlug = body.githubAppSlug.trim().replace(/\[bot\]$/i, '');
      envUpdates.GITHUB_APP_SLUG = cleanSlug;
      db.setSetting('github.appSlug', cleanSlug);
    }
    if (body.gitlabToken && body.gitlabToken.trim()) {
      envUpdates.GITLAB_TOKEN = body.gitlabToken.trim();
    }
    if (body.gitlabBaseUrl && body.gitlabBaseUrl.trim()) {
      envUpdates.GITLAB_BASE_URL = body.gitlabBaseUrl.trim();
    }
    if (body.bitbucketToken && body.bitbucketToken.trim()) {
      envUpdates.BITBUCKET_TOKEN = body.bitbucketToken.trim();
    }
    if (body.bitbucketUsername && body.bitbucketUsername.trim()) {
      envUpdates.BITBUCKET_USERNAME = body.bitbucketUsername.trim();
    }
    if (body.bitbucketBaseUrl && body.bitbucketBaseUrl.trim()) {
      envUpdates.BITBUCKET_BASE_URL = body.bitbucketBaseUrl.trim();
    }
    if (body.azureDevOpsToken && body.azureDevOpsToken.trim()) {
      envUpdates.AZURE_DEVOPS_TOKEN = body.azureDevOpsToken.trim();
    }
    if (body.azureDevOpsBaseUrl && body.azureDevOpsBaseUrl.trim()) {
      envUpdates.AZURE_DEVOPS_BASE_URL = body.azureDevOpsBaseUrl.trim();
    }
    if (body.giteaToken && body.giteaToken.trim()) {
      envUpdates.GITEA_TOKEN = body.giteaToken.trim();
    }
    if (body.giteaBaseUrl && body.giteaBaseUrl.trim()) {
      envUpdates.GITEA_BASE_URL = body.giteaBaseUrl.trim();
    }
    if (body.gitlabWebhookSecret && body.gitlabWebhookSecret.trim()) {
      envUpdates.GITLAB_WEBHOOK_SECRET = body.gitlabWebhookSecret.trim();
    }
    if (body.bitbucketWebhookSecret && body.bitbucketWebhookSecret.trim()) {
      envUpdates.BITBUCKET_WEBHOOK_SECRET = body.bitbucketWebhookSecret.trim();
    }
    if (body.azureDevOpsWebhookSecret && body.azureDevOpsWebhookSecret.trim()) {
      envUpdates.AZURE_DEVOPS_WEBHOOK_SECRET = body.azureDevOpsWebhookSecret.trim();
    }
    if (body.giteaWebhookSecret && body.giteaWebhookSecret.trim()) {
      envUpdates.GITEA_WEBHOOK_SECRET = body.giteaWebhookSecret.trim();
    }

    if (Object.keys(envUpdates).length > 0) {
      await persistSecretsRecord(envUpdates);
    }

    if (body.githubToken || body.githubAppId || body.githubAppPrivateKey) {
      void refreshPoller().catch(() => undefined);
    }

    return {
      ok: true,
      hasApiKey: Boolean(resolveActiveAiConfig().apiKey),
      hasGithubToken: Boolean(process.env.GITHUB_TOKEN),
      hasGithubApp: Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY),
      pollerActive: isPollerActive()
    };
  });

  // --- Multi-Profile AI Vault (Encrypted Per-Profile Keys + 1-Click Activation) ---
  app.get('/api/ai/profiles', async () => {
    const profiles = (db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? []).map(sanitizeProfileForApi);
    return {
      profiles,
      activeProfileId: db.getSetting<string>('ai.activeProfileId', ''),
      defaultModels: DEFAULT_MODELS_BY_PROVIDER
    };
  });

  app.post('/api/ai/profiles', async (request, reply) => {
    const body = (request.body ?? {}) as {
      id?: string;
      name?: string;
      provider?: AiProviderKind;
      model?: string;
      fastModel?: string;
      baseUrl?: string;
      temperature?: number;
      maxOutputTokens?: number;
      timeoutSec?: number;
      privacyFirewall?: boolean;
      apiKey?: string;
      customHeadersJson?: string;
      activate?: boolean;
    };
    const name = String(body.name || '').trim();
    const provider = (body.provider || 'gemini') as AiProviderKind;
    if (!name) return reply.code(400).send({ error: 'Profile name is required' });
    if (!(provider in DEFAULT_MODELS_BY_PROVIDER)) {
      return reply.code(400).send({ error: `Unsupported AI provider: ${provider}` });
    }

    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const id = (body.id || `prof-${crypto.randomUUID().slice(0, 8)}`).replace(/[^A-Za-z0-9_-]/g, '');
    const nextRecord: AiProfileRecord = {
      id,
      name: name.slice(0, 64),
      provider,
      model: String(body.model || DEFAULT_MODELS_BY_PROVIDER[provider]).trim(),
      ...(body.fastModel ? { fastModel: String(body.fastModel).trim() } : {}),
      ...(body.baseUrl !== undefined ? { baseUrl: String(body.baseUrl).trim() } : {}),
      temperature: typeof body.temperature === 'number' ? Math.max(0, Math.min(2, body.temperature)) : 0.15,
      maxOutputTokens: typeof body.maxOutputTokens === 'number' ? Math.max(256, Math.min(65536, Math.round(body.maxOutputTokens))) : 8192,
      timeoutSec: typeof body.timeoutSec === 'number' ? Math.max(10, Math.min(300, Math.round(body.timeoutSec))) : 90,
      privacyFirewall: provider === 'pollinations-free' ? true : body.privacyFirewall !== false,
      updatedAt: new Date().toISOString()
    };

    const idx = profiles.findIndex((p) => p.id === id);
    if (idx >= 0) profiles[idx] = nextRecord;
    else profiles.push(nextRecord);
    db.setSetting('ai.profiles', profiles);

    const secretUpdates: Record<string, string | undefined> = {};
    const prefix = profileEnvPrefix(id);
    if (body.apiKey && body.apiKey.trim()) {
      secretUpdates[`${prefix}_KEY`] = body.apiKey.trim();
    }
    if (body.customHeadersJson && body.customHeadersJson.trim()) {
      try {
        const parsed = JSON.parse(body.customHeadersJson.trim()) as Record<string, unknown>;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          secretUpdates[`${prefix}_HEADERS`] = JSON.stringify(parsed);
        }
      } catch {
        return reply.code(400).send({ error: 'Custom headers must be a valid JSON object.' });
      }
    }

    if (body.activate !== false) {
      db.setSetting('ai.activeProfileId', id);
      db.setSetting('ai.provider', nextRecord.provider);
      db.setSetting('ai.model', nextRecord.model);
      db.setSetting('ai.baseUrl', nextRecord.baseUrl ?? '');
      db.setSetting('ai.privacyFirewall', nextRecord.privacyFirewall);
      db.setSetting('ai.timeoutSec', nextRecord.timeoutSec);
      secretUpdates.CODEPULSE_AI_PROVIDER = nextRecord.provider;
      secretUpdates.CODEPULSE_AI_MODEL = nextRecord.model;
      if (secretUpdates[`${prefix}_KEY`]) {
        secretUpdates.CODEPULSE_AI_API_KEY = secretUpdates[`${prefix}_KEY`];
        secretUpdates[getProviderKeyEnv(nextRecord.provider)] = secretUpdates[`${prefix}_KEY`];
      } else {
        const targetEnv = getProviderKeyEnv(nextRecord.provider);
        const existingForTarget = targetEnv !== 'CODEPULSE_AI_API_KEY' ? process.env[targetEnv] : undefined;
        secretUpdates.CODEPULSE_AI_API_KEY = existingForTarget?.trim() || '';
      }
    }

    await persistSecretsRecord(secretUpdates);
    return {
      ok: true,
      profile: sanitizeProfileForApi(nextRecord),
      activeProfileId: db.getSetting<string>('ai.activeProfileId', ''),
      profiles: profiles.map(sanitizeProfileForApi)
    };
  });

  app.post('/api/ai/profiles/:id/activate', async (request, reply) => {
    const { id } = request.params as { id: string };
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const target = profiles.find((p) => p.id === id);
    if (!target) return reply.code(404).send({ error: 'AI profile not found' });

    db.setSetting('ai.activeProfileId', target.id);
    db.setSetting('ai.provider', target.provider);
    db.setSetting('ai.model', target.model);
    db.setSetting('ai.baseUrl', target.baseUrl ?? '');
    db.setSetting('ai.privacyFirewall', target.privacyFirewall);
    db.setSetting('ai.timeoutSec', target.timeoutSec);

    const prefix = profileEnvPrefix(target.id);
    const savedKey = process.env[`${prefix}_KEY`];
    const providerKeyEnv = getProviderKeyEnv(target.provider);
    const fallbackProviderKey = providerKeyEnv !== 'CODEPULSE_AI_API_KEY' ? process.env[providerKeyEnv] : undefined;
    const effectiveKey = savedKey?.trim() || fallbackProviderKey?.trim() || '';
    const updates: Record<string, string | undefined> = {
      CODEPULSE_AI_PROVIDER: target.provider,
      CODEPULSE_AI_MODEL: target.model,
      CODEPULSE_AI_BASE_URL: target.baseUrl ?? '',
      CODEPULSE_AI_API_KEY: effectiveKey,
      ...(effectiveKey && providerKeyEnv !== 'CODEPULSE_AI_API_KEY' ? { [providerKeyEnv]: effectiveKey } : {})
    };
    await persistSecretsRecord(updates);

    return {
      ok: true,
      activeProfileId: target.id,
      profile: sanitizeProfileForApi(target)
    };
  });

  app.delete('/api/ai/profiles/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const next = profiles.filter((p) => p.id !== id);
    if (next.length === profiles.length) return reply.code(404).send({ error: 'AI profile not found' });
    db.setSetting('ai.profiles', next);

    const prefix = profileEnvPrefix(id);
    delete process.env[`${prefix}_KEY`];
    delete process.env[`${prefix}_HEADERS`];
    await persistSecretsRecord({ [`${prefix}_KEY`]: '', [`${prefix}_HEADERS`]: '' }).catch(() => undefined);

    const activeId = db.getSetting<string>('ai.activeProfileId', '');
    if (activeId === id) {
      const fallbackProf = next[0];
      db.setSetting('ai.activeProfileId', fallbackProf?.id ?? '');
      if (fallbackProf) {
        const fbPrefix = profileEnvPrefix(fallbackProf.id);
        const fbKey = process.env[`${fbPrefix}_KEY`]?.trim() || '';
        const fbEnvName = getProviderKeyEnv(fallbackProf.provider);
        const envFallback = fbEnvName !== 'CODEPULSE_AI_API_KEY' ? process.env[fbEnvName]?.trim() || '' : '';
        db.setSetting('ai.provider', fallbackProf.provider);
        db.setSetting('ai.model', fallbackProf.model);
        db.setSetting('ai.baseUrl', fallbackProf.baseUrl ?? '');
        await persistSecretsRecord({
          CODEPULSE_AI_PROVIDER: fallbackProf.provider,
          CODEPULSE_AI_MODEL: fallbackProf.model,
          CODEPULSE_AI_BASE_URL: fallbackProf.baseUrl ?? '',
          CODEPULSE_AI_API_KEY: fbKey || envFallback
        }).catch(() => undefined);
      } else {
        db.setSetting('ai.provider', 'pollinations-free');
        db.setSetting('ai.model', 'openai-fast');
        db.setSetting('ai.baseUrl', '');
        await persistSecretsRecord({
          CODEPULSE_AI_PROVIDER: 'pollinations-free',
          CODEPULSE_AI_MODEL: 'openai-fast',
          CODEPULSE_AI_BASE_URL: '',
          CODEPULSE_AI_API_KEY: ''
        }).catch(() => undefined);
      }
    }
    return {
      ok: true,
      activeProfileId: db.getSetting<string>('ai.activeProfileId', ''),
      profiles: next.map(sanitizeProfileForApi)
    };
  });

  function collectConfiguredProviderCredentials(): {
    apiKeys: Record<string, string | undefined>;
    baseUrls: Record<string, string | undefined>;
  } {
    const apiKeys: Record<string, string | undefined> = {};
    const baseUrls: Record<string, string | undefined> = {};
    for (const p of PROVIDER_REGISTRY) {
      const envVal = process.env[p.envKeyName]?.trim();
      if (envVal && envVal !== 'local') {
        apiKeys[p.id] = envVal;
      }
    }
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    for (const prof of profiles) {
      const canonical = resolveCanonicalProviderId(prof.provider);
      const profKey = process.env[`${profileEnvPrefix(prof.id)}_KEY`]?.trim();
      if (profKey && profKey !== 'local' && !apiKeys[canonical]) {
        apiKeys[canonical] = profKey;
      }
      if (prof.baseUrl?.trim() && !baseUrls[canonical]) {
        baseUrls[canonical] = prof.baseUrl.trim();
      }
    }
    const activeProv = db.getSetting<string>('ai.provider', '');
    if (activeProv) {
      const canonicalActive = resolveCanonicalProviderId(activeProv);
      const activeKey = process.env.CODEPULSE_AI_API_KEY?.trim();
      if (activeKey && activeKey !== 'local' && !apiKeys[canonicalActive]) {
        apiKeys[canonicalActive] = activeKey;
      }
      const activeBase = db.getSetting<string>('ai.baseUrl', '')?.trim();
      if (activeBase && !baseUrls[canonicalActive]) {
        baseUrls[canonicalActive] = activeBase;
      }
    }
    return { apiKeys, baseUrls };
  }

  app.get('/api/settings/models', async () => {
    const creds = collectConfiguredProviderCredentials();
    const catalog = await discoverModels({
      apiKeys: creds.apiKeys,
      baseUrls: creds.baseUrls,
      cacheOnly: true,
      airGapMode: Boolean(db.getSetting<boolean>('network.airGapMode', false)),
      fetchImpl: options.fetchImpl
    }).catch(() => null);
    const merged: Record<string, string[]> = { ...CURATED_AI_MODELS };
    if (catalog) {
      const grouped = new Map<string, string[]>();
      for (const m of catalog.allModels) {
        if (!grouped.has(m.providerId)) grouped.set(m.providerId, []);
        const list = grouped.get(m.providerId)!;
        if (!list.includes(m.id)) list.push(m.id);
      }
      for (const [pid, list] of grouped.entries()) {
        merged[pid] = list;
        if (pid === 'open_router') merged.openrouter = list;
        if (pid === 'github_models') merged['github-models'] = list;
        if (pid === 'openai_custom') merged['openai-compatible'] = list;
      }
    }
    return {
      models: merged,
      providers: getRegisteredProvidersSorted()
    };
  });

  app.get('/api/ai/catalog', async (request) => {
    const qObj = (request.query ?? {}) as {
      refresh?: string;
      q?: string;
      provider?: string;
      freeOnly?: string;
    };
    const refresh = qObj.refresh === '1' || qObj.refresh === 'true';
    const freeOnly = qObj.freeOnly === '1' || qObj.freeOnly === 'true';
    const creds = collectConfiguredProviderCredentials();
    const catalog = await discoverModels({
      apiKeys: creds.apiKeys,
      baseUrls: creds.baseUrls,
      refresh,
      airGapMode: Boolean(db.getSetting<boolean>('network.airGapMode', false)),
      fetchImpl: options.fetchImpl
    });
    const filtered = searchProvidersAndModels(catalog, qObj.q ?? '', {
      providerId: qObj.provider || undefined,
      freeOnly
    });
    return {
      providers: filtered.providers,
      freeModels: filtered.freeModels,
      paidModels: filtered.paidModels,
      totalModels: filtered.allModels.length,
      freeCount: filtered.freeModels.length,
      paidCount: filtered.paidModels.length,
      liveProviders: catalog.liveProviders ?? [],
      fallbackProviders: catalog.fallbackProviders ?? [],
      cacheUpdatedAt: catalog.cacheUpdatedAt,
      fromCache: catalog.fromCache
    };
  });

  app.post('/api/ai/providers/models', async (request, reply) => {
    const body = (request.body ?? {}) as {
      provider?: string;
      apiKey?: string;
      baseUrl?: string;
    };
    const rawProv = String(body.provider ?? '').trim();
    if (!rawProv) return reply.code(400).send({ ok: false, error: 'Provider id is required.' });
    const desc = resolveProviderDescriptor(rawProv);
    const canonical = desc?.id ?? rawProv;
    const creds = collectConfiguredProviderCredentials();
    const apiKey = body.apiKey?.trim() || creds.apiKeys[canonical] || undefined;
    const baseUrl = body.baseUrl?.trim() || creds.baseUrls[canonical] || undefined;
    const res = await discoverProviderModels(canonical, {
      apiKey,
      baseUrl,
      airGapMode: Boolean(db.getSetting<boolean>('network.airGapMode', false)),
      fetchImpl: options.fetchImpl
    });
    return {
      ok: res.ok,
      provider: res.providerId,
      providerName: res.providerName,
      source: res.source,
      models: res.models.map((m) => m.id),
      freeModels: res.freeModels,
      paidModels: res.paidModels,
      ...(res.error ? { error: res.error } : {})
    };
  });

  app.post('/api/settings/test-ai', async (request) => {
    const body = (request.body ?? {}) as {
      profileId?: string;
      provider?: AiProviderKind;
      model?: string;
      baseUrl?: string;
      apiKey?: string;
      temperature?: number;
      timeoutSec?: number;
    };
    const cfg = resolveActiveAiConfig({
      profileId: body.profileId,
      provider: body.provider,
      model: body.model,
      baseUrl: body.baseUrl,
      apiKey: body.apiKey || undefined,
      temperature: body.temperature,
      timeoutMs: body.timeoutSec ? body.timeoutSec * 1000 : undefined,
      fetchImpl: options.fetchImpl
    });

    const client = new ByokAiClient(cfg);
    if (!client.isConfigured()) {
      return { ok: false, provider: cfg.provider, model: cfg.model, error: 'No API key configured for this provider.' };
    }

    const start = performance.now();
    try {
      await client.complete({
        systemPrompt: 'Reply with OK.',
        userPrompt: 'Ping',
        maxOutputTokens: 16,
        temperature: 0
      });
      return {
        ok: true,
        provider: cfg.provider,
        model: cfg.model,
        latencyMs: Math.round(performance.now() - start)
      };
    } catch (err) {
      return {
        ok: false,
        provider: cfg.provider,
        model: cfg.model,
        error: maskSecrets((err as Error).message)
      };
    }
  });

  app.post('/api/settings/detect-local-models', async () => {
    const f = options.fetchImpl ?? fetch;
    const probeJson = async (url: string): Promise<unknown | null> => {
      try {
        const r = await f(url, { signal: AbortSignal.timeout(1800) });
        if (!r.ok) return null;
        return await r.json();
      } catch {
        return null;
      }
    };
    const ollamaUrl = 'http://127.0.0.1:11434';
    const lmStudioUrl = 'http://127.0.0.1:1234';
    const llamaCppUrl = 'http://127.0.0.1:8080';
    const janUrl = 'http://127.0.0.1:1337';

    const [ollamaData, lmData, llamaCppData, janData] = await Promise.all([
      probeJson(`${ollamaUrl}/api/tags`),
      probeJson(`${lmStudioUrl}/v1/models`),
      probeJson(`${llamaCppUrl}/v1/models`),
      probeJson(`${janUrl}/v1/models`)
    ]);

    const extractOpenAiModels = (data: unknown): string[] =>
      Array.isArray((data as { data?: Array<{ id?: string }> } | null)?.data)
        ? (data as { data: Array<{ id?: string }> }).data.map((m) => String(m.id || '')).filter(Boolean)
        : [];

    const ollamaModels = Array.isArray((ollamaData as { models?: Array<{ name?: string }> } | null)?.models)
      ? (ollamaData as { models: Array<{ name?: string }> }).models.map((m) => String(m.name || '')).filter(Boolean)
      : [];
    const lmModels = extractOpenAiModels(lmData);
    const llamaCppModels = extractOpenAiModels(llamaCppData);
    const janModels = extractOpenAiModels(janData);

    const servers = [
      { id: 'ollama', label: 'Ollama (:11434)', running: ollamaData !== null, baseUrl: `${ollamaUrl}/v1`, models: ollamaModels },
      { id: 'lmstudio', label: 'LM Studio (:1234)', running: lmData !== null, baseUrl: `${lmStudioUrl}/v1`, models: lmModels },
      { id: 'llamacpp', label: 'llama.cpp / vLLM (:8080)', running: llamaCppData !== null, baseUrl: `${llamaCppUrl}/v1`, models: llamaCppModels },
      { id: 'jan', label: 'Jan.ai (:1337)', running: janData !== null, baseUrl: `${janUrl}/v1`, models: janModels }
    ];

    return {
      ollama: { running: ollamaData !== null, baseUrl: `${ollamaUrl}/v1`, models: ollamaModels },
      lmStudio: { running: lmData !== null, baseUrl: `${lmStudioUrl}/v1`, models: lmModels },
      llamaCpp: { running: llamaCppData !== null, baseUrl: `${llamaCppUrl}/v1`, models: llamaCppModels },
      janAi: { running: janData !== null, baseUrl: `${janUrl}/v1`, models: janModels },
      servers
    };
  });

  app.get('/api/settings/hardware', async (request) => {
    const q = request.query as { refresh?: string };
    const hw = await probeHardwareCapabilities(q.refresh === '1' || q.refresh === 'true');
    const aiCfg = resolveActiveAiConfig();
    return {
      ...hw,
      airGapMode: Boolean(aiCfg.airGapMode)
    };
  });

  app.get('/api/repos/:repoId/automation', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo) return reply.code(404).send({ error: 'Repo not found' });
    const sched = db.getRepoSchedule(repoId) ?? {
      repoId,
      watchEnabled: false,
      intervalMinutes: 0,
      cronExpr: null,
      paused: false,
      lastRunAt: null,
      nextRunAt: null,
      updatedAt: new Date().toISOString()
    };
    return { schedule: sched, watchActive: automationHandles.hasWatcher(repoId), sweepActive: automationHandles.hasSweep(repoId) };
  });

  app.put('/api/repos/:repoId/automation', async (request, reply) => {
    const { repoId } = request.params as { repoId: string };
    const repo = db.getRepo(repoId);
    if (!repo) return reply.code(404).send({ error: 'Repo not found' });
    const body = (request.body ?? {}) as {
      watchEnabled?: boolean;
      intervalMinutes?: number;
      cronExpr?: string | null;
      paused?: boolean;
    };
    const schedule = db.upsertRepoSchedule({
      repoId,
      watchEnabled: body.watchEnabled,
      intervalMinutes: body.intervalMinutes,
      cronExpr: body.cronExpr,
      paused: body.paused
    });
    applyRepoAutomationRuntime?.(repoId);
    return { schedule, watchActive: automationHandles.hasWatcher(repoId), sweepActive: automationHandles.hasSweep(repoId) };
  });

}
