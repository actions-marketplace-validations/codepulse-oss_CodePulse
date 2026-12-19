import path from 'node:path';
import {
  ByokAiClient,
  TreeSitterGraphIndexer,
  auditMcpConfigsAndSkills,
  buildAttackSurfaceMap,
  buildRopaDataFlowMap,
  discoverEligibleProjectFiles,
  inspectInstalledSecurityEngines,
  resolveAiConfigFromEnv,
  runActiveProofHarness,
  runCrossFileTaintTracker,
  runLlmRedTeamProbes
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerSecurityHarnessTools(ctx: McpToolContext): void {
  const { db, defaultRepoPath, resolveRepo, ensureGraphIndexed, registerTool } = ctx;

  registerTool(
    'codepulse_attack_surface',
    async ({ repoPath, files }: { repoPath?: string; files?: string[] }) => {
      const abs = path.resolve(repoPath ?? defaultRepoPath);
      const targetFiles = files && files.length > 0 ? files : await discoverEligibleProjectFiles(abs);
      const res = await buildAttackSurfaceMap({ repoPath: abs, files: targetFiles });
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    }
  );

  registerTool(
    'codepulse_trace_taint',
    async ({ repoPath, files }: { repoPath?: string; files?: string[] }) => {
      const repo = resolveRepo(repoPath);
      const abs = repo.localPath ?? defaultRepoPath;
      const targetFiles = files && files.length > 0 ? files : await discoverEligibleProjectFiles(abs);
      await ensureGraphIndexed(repo.id, abs, false);
      const nodes = db.getAstNodesForRepo(repo.id);
      const edges = db.getAstEdgesForRepo(repo.id);
      const indexer = new TreeSitterGraphIndexer(db);
      const taint = await runCrossFileTaintTracker({
        repoPath: abs,
        files: targetFiles,
        nodes,
        edges,
        blastLookup: (file: string) => indexer.queryBlastRadius(repo.id, [file], [])
      });
      const ropa = await buildRopaDataFlowMap({ repoPath: abs, files: targetFiles });
      return { content: [{ type: 'text', text: JSON.stringify({ taintCount: taint.length, taint: taint.slice(0, 50), ropa }, null, 2) }] };
    }
  );

  registerTool(
    'codepulse_audit_mcp_configs',
    async ({ repoPath, files }: { repoPath?: string; files?: string[] }) => {
      const abs = path.resolve(repoPath ?? defaultRepoPath);
      const targetFiles = files && files.length > 0 ? files : await discoverEligibleProjectFiles(abs);
      const findings = await auditMcpConfigsAndSkills({ repoPath: abs, files: targetFiles });
      return { content: [{ type: 'text', text: JSON.stringify({ count: findings.length, findings }, null, 2) }] };
    }
  );

  registerTool(
    'codepulse_run_active_proof',
    async (args: {
      targetUrl: string;
      authorized?: boolean;
      allowedHosts?: string[];
      canaryQueryParam?: string;
      jwtProtectedPath?: string;
      racePath?: string;
      userAToken?: string;
      userBResourcePath?: string;
    }) => {
      const res = await runActiveProofHarness({
        targetUrl: args.targetUrl,
        authorized: Boolean(args.authorized),
        allowedHosts: args.allowedHosts,
        canaryQueryParam: args.canaryQueryParam,
        jwtProtectedPath: args.jwtProtectedPath,
        racePath: args.racePath,
        userAToken: args.userAToken,
        userBResourcePath: args.userBResourcePath
      });
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    }
  );

  registerTool(
    'codepulse_llm_redteam_probe',
    async ({ targetUrl, authorized }: { targetUrl?: string; authorized?: boolean }) => {
      const aiCfg = resolveAiConfigFromEnv();
      const client = new ByokAiClient(aiCfg);
      const res = await runLlmRedTeamProbes({
        targetUrl,
        authorized: Boolean(authorized),
        completeFn: async ({ systemPrompt, userPrompt }) => {
          const out = await client.complete({ systemPrompt, userPrompt, temperature: 0 });
          return out.text;
        }
      });
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    }
  );

  registerTool('codepulse_engines_status', async () => {
    const engines = await inspectInstalledSecurityEngines();
    return { content: [{ type: 'text', text: JSON.stringify({ engines }, null, 2) }] };
  });
}
