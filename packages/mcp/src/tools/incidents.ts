import {
  DEFAULT_MODELS_BY_PROVIDER,
  addIgnoredPattern,
  correlateIncidentStackTrace,
  findHistoricalRegressions,
  maskSecrets,
  resolveAiConfigFromEnv,
  type AiProfileRecord
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerIncidentTools(ctx: McpToolContext): void {
  const { db, queue, defaultRepoPath, mcpError, resolveRepo, registerTool } = ctx;

  registerTool('list_ai_profiles', async () => {
    const rawProfiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const activeProfileId = db.getSetting<string>('ai.activeProfileId', '') ?? '';
    const sanitized = rawProfiles.map((p) => ({
      id: p.id,
      name: p.name,
      provider: p.provider,
      model: p.model,
      fastModel: p.fastModel,
      baseUrl: p.baseUrl,
      temperature: p.temperature,
      maxOutputTokens: p.maxOutputTokens,
      timeoutSec: p.timeoutSec,
      privacyFirewall: p.privacyFirewall,
      hasApiKey: Boolean(p.hasApiKey),
      maskedKey: p.maskedKey ? maskSecrets(p.maskedKey) : '',
      updatedAt: p.updatedAt
    }));
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              activeProfileId,
              activeProvider: db.getSetting<string>('ai.provider', 'pollinations-free'),
              activeModel: db.getSetting<string>('ai.model', DEFAULT_MODELS_BY_PROVIDER['pollinations-free']),
              profiles: sanitized
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool('switch_ai_profile', async ({ profileId }: { profileId: string }) => {
    const profiles = db.getSetting<AiProfileRecord[]>('ai.profiles', []) ?? [];
    const target = profiles.find((p) => p.id === profileId);
    if (!target) {
      return mcpError(`AI profile "${profileId}" not found.`, 'Run list_ai_profiles to inspect valid profile IDs.');
    }
    db.setSetting('ai.activeProfileId', target.id);
    db.setSetting('ai.provider', target.provider);
    db.setSetting('ai.model', target.model);
    if (target.fastModel !== undefined) db.setSetting('ai.fastModel', target.fastModel);
    if (target.baseUrl !== undefined) db.setSetting('ai.baseUrl', target.baseUrl);
    db.setSetting('ai.privacyFirewall', target.privacyFirewall);
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ switched: true, activeProfileId: target.id, provider: target.provider, model: target.model })
        }
      ]
    };
  });

  registerTool('get_settings', async () => {
    const cfg = resolveAiConfigFromEnv({
      provider: db.getSetting('ai.provider'),
      model: db.getSetting('ai.model'),
      baseUrl: db.getSetting('ai.baseUrl')
    });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              provider: cfg.provider,
              model: cfg.model,
              activeProfileId: db.getSetting<string>('ai.activeProfileId', ''),
              language: db.getSetting<string>('ui.language', 'en'),
              theme: db.getSetting<string>('ui.theme', 'obsidian'),
              concurrency: queue.concurrency,
              privacyFirewall: db.getSetting<boolean>('ai.privacyFirewall', true) !== false,
              airGapMode: db.getSetting<boolean>('network.airGapMode', false) === true,
              maxFileKb: db.getSetting<number>('scan.maxFileKb', 512),
              autoScanOpenPrsOnPoll: db.getSetting<boolean>('github.autoScanOpenPrsOnPoll', false) === true,
              enableOsv: db.getSetting<boolean>('scan.enableOsv', true) !== false,
              enableRadar: db.getSetting<boolean>('scan.enableRadar', true) !== false,
              includeSeoGeo: db.getSetting<boolean>('scan.includeSeoGeo', true) !== false
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool('update_settings', async (args: Record<string, unknown>) => {
    if (args.language !== undefined) db.setSetting('ui.language', args.language);
    if (args.theme !== undefined) db.setSetting('ui.theme', args.theme);
    if (typeof args.concurrency === 'number') {
      queue.setConcurrency(args.concurrency);
      db.setSetting('scan.concurrency', queue.concurrency);
    }
    if (args.privacyFirewall !== undefined) db.setSetting('ai.privacyFirewall', args.privacyFirewall);
    if (args.airGapMode !== undefined) db.setSetting('network.airGapMode', args.airGapMode);
    if (args.maxFileKb !== undefined) db.setSetting('scan.maxFileKb', args.maxFileKb);
    if (args.autoScanOpenPrsOnPoll !== undefined) db.setSetting('github.autoScanOpenPrsOnPoll', args.autoScanOpenPrsOnPoll);
    if (args.enableOsv !== undefined) db.setSetting('scan.enableOsv', args.enableOsv);
    if (args.enableRadar !== undefined) db.setSetting('scan.enableRadar', args.enableRadar);
    if (args.includeSeoGeo !== undefined) db.setSetting('scan.includeSeoGeo', args.includeSeoGeo);
    return {
      content: [{ type: 'text', text: JSON.stringify({ updated: true, applied: Object.keys(args).filter((k) => args[k] !== undefined) }) }]
    };
  });

  registerTool(
    'update_finding_status',
    async ({
      findingId,
      status,
      reason
    }: {
      findingId: string;
      status: 'open' | 'uncertain' | 'verified_fixed' | 'still_open' | 'dismissed';
      reason?: string;
    }) => {
      const finding = db.getFinding(findingId);
      if (!finding) return mcpError(`Finding "${findingId}" not found.`);
      db.updateFindingStatus(findingId, status);
      if (status === 'dismissed') {
        const repo = db.getRepo(finding.repoId);
        if (repo?.localPath) {
          await addIgnoredPattern(repo.localPath, {
            finding,
            reason: reason || 'Dismissed via CodePulse MCP'
          }).catch(() => undefined);
        }
      }
      return { content: [{ type: 'text', text: JSON.stringify({ updated: true, findingId, status }) }] };
    }
  );

  registerTool(
    'codepulse_correlate_incident',
    async ({
      traceOrPayload,
      repoPath,
      repoId,
      includeHistory
    }: {
      traceOrPayload: string;
      repoPath?: string;
      repoId?: string;
      includeHistory: boolean;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const absRepo = repo.localPath ?? defaultRepoPath;
        const correlation = await correlateIncidentStackTrace({
          repoPath: absRepo,
          traceOrPayload,
          db,
          repoId: repo.id
        });
        const files = correlation.frames
          .map((f) => f.resolvedFile ?? f.rawFile)
          .filter((v): v is string => Boolean(v));
        const regressions =
          correlation.historicalRegressions.length > 0
            ? correlation.historicalRegressions
            : includeHistory
              ? await findHistoricalRegressions({
                  repoPath: absRepo,
                  files,
                  queryText: files.join(' '),
                  db,
                  repoId: repo.id
                }).catch(() => [])
              : [];
        return {
          content: [{ type: 'text', text: JSON.stringify({ ...correlation, historicalRegressions: regressions }, null, 2) }]
        };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );
}
