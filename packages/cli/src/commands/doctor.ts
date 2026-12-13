import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  ByokAiClient,
  commandExists,
  resolveAiConfigFromEnv,
  resolveTelemetryEndpoint,
  testTelemetryHealth
} from '@codepulse-oss/core';
import { detectInstalledPlatforms } from '@codepulse-oss/mcp';
import { readPackageVersion } from '../args.js';

export async function runDoctorCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const aiCfg = resolveAiConfigFromEnv();
  const aiClient = new ByokAiClient(aiCfg);
  const telemetryEndpoint = resolveTelemetryEndpoint() || 'disabled';
  const crashLogPath = process.env.CODEPULSE_CRASH_LOG_PATH || path.join(os.homedir(), '.codepulse', 'crash.log');
  const [hasGit, hasSemgrep, hasGitleaks, hasGh, platforms, telemetryHealth, crashStat] = await Promise.all([
    commandExists('git'),
    commandExists(process.env.CODEPULSE_SEMGREP_BIN ?? 'semgrep'),
    commandExists(process.env.CODEPULSE_GITLEAKS_BIN ?? 'gitleaks'),
    commandExists('gh'),
    detectInstalledPlatforms(repoPath),
    telemetryEndpoint !== 'disabled'
      ? testTelemetryHealth(telemetryEndpoint)
      : Promise.resolve<Awaited<ReturnType<typeof testTelemetryHealth>>>({
          ok: false,
          endpoint: 'disabled',
          status: 0,
          latencyMs: 0
        }),
    fs.stat(crashLogPath).catch(() => null)
  ]);

  const report = {
    version: await readPackageVersion(),
    node: process.version,
    platform: process.platform,
    repoPath,
    tools: { git: hasGit, semgrep: hasSemgrep, gitleaks: hasGitleaks, gh: hasGh },
    ai: { provider: aiCfg.provider, model: aiCfg.model, configured: aiClient.isConfigured() },
    telemetry: {
      endpoint: telemetryHealth.endpoint,
      reachable: telemetryHealth.ok,
      status: telemetryHealth.status,
      latencyMs: telemetryHealth.latencyMs,
      ...(telemetryHealth.service ? { service: telemetryHealth.service } : {}),
      ...(telemetryHealth.error ? { error: telemetryHealth.error } : {})
    },
    crashLog: {
      path: crashLogPath,
      exists: Boolean(crashStat),
      bytes: crashStat?.size ?? 0
    },
    detectedAgents: platforms
      .filter((p) => p.detected)
      .map((p) => ({
        platform: p.platform,
        configured: p.configured,
        configPath: p.configPath
      }))
  };
  console.log(JSON.stringify(report, null, 2));
}
