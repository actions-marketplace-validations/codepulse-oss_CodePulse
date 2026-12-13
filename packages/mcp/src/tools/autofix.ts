import {
  ByokAiClient,
  GitAdapter,
  SAFE_DEVELOPER_ALLOWLIST,
  generateProjectDocs,
  generateProjectSbom,
  generateUnitTestsForTarget,
  maskSecrets,
  parseSafeDeveloperCommand,
  proveFindingAndFix,
  resolveAiConfigFromEnv,
  runCommand,
  runControlledAutoFix,
  runMigrationReplayAudit
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerAutofixTools(ctx: McpToolContext): void {
  const { db, defaultRepoPath, mcpError, resolveRepo, registerTool } = ctx;

  registerTool('generate_docs', async ({ repoPath, outputDir }: { repoPath?: string; outputDir?: string }) => {
    const repo = resolveRepo(repoPath);
    const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
    const docs = await generateProjectDocs({
      db,
      repoId: repo.id,
      repoPath: repo.localPath ?? defaultRepoPath,
      repoName: repo.name,
      outputDir,
      aiClient
    });
    return {
      content: [{ type: 'text', text: JSON.stringify({ writtenFiles: docs.writtenFiles, architectureMd: docs.architectureMd }) }]
    };
  });

  registerTool(
    'propose_autofix',
    async ({ findingId, repoPath, optIn }: { findingId: string; repoPath?: string; optIn: boolean }) => {
      const repo = resolveRepo(repoPath);
      const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
      const attempt = await runControlledAutoFix(db, {
        repoId: repo.id,
        repoPath: repo.localPath ?? defaultRepoPath,
        findingId,
        optIn,
        aiClient
      });
      return { content: [{ type: 'text', text: JSON.stringify(attempt, null, 2) }] };
    }
  );

  registerTool(
    'generate_unit_tests',
    async ({
      repoPath,
      targetFile,
      findingId,
      writeToDisk
    }: {
      repoPath?: string;
      targetFile: string;
      findingId?: string;
      writeToDisk: boolean;
    }) => {
      const repo = resolveRepo(repoPath);
      const absRepo = repo.localPath ?? defaultRepoPath;
      const astNodes = db.getAstNodesForRepo(repo.id);
      const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
      let finding;
      if (findingId) {
        for (const j of db.listJobs(20)) {
          const hit = j.resultJson?.findings.find((f) => f.id === findingId);
          if (hit) {
            finding = hit;
            break;
          }
        }
      }
      const generated = await generateUnitTestsForTarget({
        repoPath: absRepo,
        targetFile,
        finding,
        astNodes,
        aiClient,
        writeToDisk
      });
      return { content: [{ type: 'text', text: JSON.stringify(generated, null, 2) }] };
    }
  );

  registerTool('generate_sbom', async ({ repoPath, format }: { repoPath?: string; format: 'cyclonedx' | 'spdx' }) => {
    const repo = resolveRepo(repoPath);
    const absRepo = repo.localPath ?? defaultRepoPath;
    const sbom = await generateProjectSbom({
      repoPath: absRepo,
      repoName: repo.name,
      format
    });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              format: sbom.format,
              componentCount: sbom.componentCount,
              manifestsScanned: sbom.manifestsScanned,
              document: sbom.document
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool(
    'run_terminal_command',
    async ({ command, repoPath, repoId }: { command: string; repoPath?: string; repoId?: string }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      let parsed;
      try {
        parsed = parseSafeDeveloperCommand(command);
      } catch (err) {
        return mcpError((err as Error).message, `Allowed commands: ${SAFE_DEVELOPER_ALLOWLIST.join(', ')}`);
      }
      try {
        const res = await runCommand(parsed.bin, parsed.args, { cwd: absRepo, timeoutMs: 90_000 });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: res.exitCode === 0,
                  exitCode: res.exitCode,
                  cwd: absRepo,
                  output: maskSecrets(`${res.stdout}\n${res.stderr}`.trim().slice(0, 14_000))
                },
                null,
                2
              )
            }
          ]
        };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'prove_finding_and_fix',
    async ({
      repoPath,
      repoId,
      findingId,
      customPatchByFile,
      reproTestPath,
      reproTestContent,
      testCommand
    }: {
      repoPath?: string;
      repoId?: string;
      findingId: string;
      customPatchByFile?: Record<string, string>;
      reproTestPath?: string;
      reproTestContent?: string;
      testCommand?: string[];
    }) => {
      try {
        if (testCommand && testCommand.length > 0) {
          parseSafeDeveloperCommand(testCommand.join(' '));
        }
        const repo = resolveRepo(repoPath, repoId);
        const res = await proveFindingAndFix(db, {
          repoId: repo.id,
          repoPath: repo.localPath ?? defaultRepoPath,
          findingId,
          customPatchByFile,
          reproTestPath,
          reproTestContent,
          testCommand
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'codepulse_replay_migration',
    async ({
      repoPath,
      repoId,
      files,
      enablePglite,
      baseRef
    }: {
      repoPath?: string;
      repoId?: string;
      files?: string[];
      enablePglite: boolean;
      baseRef?: string;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const absRepo = repo.localPath ?? defaultRepoPath;
        let targetFiles = files ?? [];
        if (targetFiles.length === 0) {
          const git = new GitAdapter(absRepo);
          targetFiles = (await git.isGitRepo()) ? await git.listTrackedFiles() : [];
        }
        const res = await runMigrationReplayAudit({
          repoPath: absRepo,
          files: targetFiles,
          enablePglite,
          baseRef
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );
}
