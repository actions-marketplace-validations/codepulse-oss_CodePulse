import fs from 'node:fs/promises';
import {
  GitAdapter,
  ProjectBrain,
  evaluateConstitutionRules,
  maskSecrets,
  preflightEditGuard,
  safeResolveInside,
  syncRepoConstitution,
  verifyAgentPatch,
  writeFileAtomic,
  type FindingSeverity
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerConstitutionTools(ctx: McpToolContext): void {
  const { db, defaultRepoPath, mcpError, resolveRepo, registerTool } = ctx;

  registerTool('get_rules', async ({ repoPath, repoId }: { repoPath?: string; repoId?: string }) => {
    const repo = resolveRepo(repoPath, repoId);
    const absRepo = repo.localPath ?? defaultRepoPath;
    const ymlPath = safeResolveInside(absRepo, '.codepulse.yml');
    const ignorePath = safeResolveInside(absRepo, '.codepulseignore');
    const ymlContent = await fs.readFile(ymlPath, 'utf8').catch(() => null);
    const ignoreContent = await fs.readFile(ignorePath, 'utf8').catch(() => '');
    const outputRule = db.getOutputRuleForRepo(repo.id) ?? db.getOutputRuleForRepo(null);
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              repoId: repo.id,
              hasCodepulseYml: ymlContent !== null,
              codepulseYml: ymlContent ?? 'privacy_firewall: true\narchitecture:\n  forbidCircular: true\n',
              ignorePatterns: ignoreContent.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')),
              outputRule
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool(
    'update_rules',
    async ({
      repoPath,
      repoId,
      codepulseYml,
      outputRule
    }: {
      repoPath?: string;
      repoId?: string;
      codepulseYml?: string;
      outputRule?: {
        exportDir?: string;
        autoSave?: boolean;
        postGithubComments?: boolean;
        commentPolicy?: 'fresh_per_commit' | 'update_summary';
        minSeverity?: FindingSeverity;
      };
    }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      if (typeof codepulseYml === 'string') {
        const ymlPath = safeResolveInside(absRepo, '.codepulse.yml');
        await writeFileAtomic(ymlPath, codepulseYml, absRepo);
      }
      let savedRule = null;
      if (outputRule) {
        const existing = db.getOutputRuleForRepo(repo.id);
        savedRule = db.upsertOutputRule({
          id: `rule-${repo.id}`,
          repoId: repo.id,
          exportDir: outputRule.exportDir ?? existing?.exportDir ?? './reports',
          filenameTemplate: existing?.filenameTemplate ?? '{repo}-{branch}-{date}-{mode}.md',
          autoSave: outputRule.autoSave ?? existing?.autoSave ?? false,
          postGithubComments: outputRule.postGithubComments ?? existing?.postGithubComments ?? true,
          commentPolicy: outputRule.commentPolicy ?? existing?.commentPolicy ?? 'update_summary',
          minSeverity: outputRule.minSeverity ?? existing?.minSeverity ?? 'low'
        });
      }
      return { content: [{ type: 'text', text: JSON.stringify({ updated: true, repoId: repo.id, savedRule }, null, 2) }] };
    }
  );

  registerTool(
    'preflight_edit_guard',
    async ({
      repoPath,
      repoId,
      targetFile,
      symbolName,
      intentSummary
    }: {
      repoPath?: string;
      repoId?: string;
      targetFile: string;
      symbolName?: string;
      intentSummary?: string;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const res = await preflightEditGuard({
          db,
          repoId: repo.id,
          repoPath: repo.localPath ?? defaultRepoPath,
          targetFile,
          symbolName,
          intentSummary
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'verify_agent_patch',
    async ({ repoPath, repoId, changedFiles }: { repoPath?: string; repoId?: string; changedFiles: string[] }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const res = await verifyAgentPatch({
          db,
          repoId: repo.id,
          repoPath: repo.localPath ?? defaultRepoPath,
          changedFiles
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool('sync_repo_constitution', async ({ repoPath, repoId }: { repoPath?: string; repoId?: string }) => {
    try {
      const repo = resolveRepo(repoPath, repoId);
      const abs = repo.localPath ?? defaultRepoPath;
      const synced = await syncRepoConstitution({ repoPath: abs });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                configPath: synced.configPath,
                sources: synced.constitution.sources,
                rulesCount: synced.constitution.rules.length,
                rules: synced.constitution.rules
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
  });

  registerTool(
    'get_module_brain',
    async ({
      repoPath,
      repoId,
      query,
      modulePath,
      limit
    }: {
      repoPath?: string;
      repoId?: string;
      query?: string;
      modulePath?: string;
      limit?: number;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const brain = new ProjectBrain(db);
        const res = brain.queryModuleBrain({ repoId: repo.id, query, modulePath, limit });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'record_architecture_decision',
    async ({
      repoPath,
      repoId,
      kind,
      modulePath,
      title,
      body,
      tags,
      outcome
    }: {
      repoPath?: string;
      repoId?: string;
      kind: 'decision' | 'review_learning' | 'bug_history' | 'convention';
      modulePath?: string;
      title: string;
      body: string;
      tags?: string[];
      outcome?: 'accepted' | 'rejected' | 'fixed';
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const brain = new ProjectBrain(db);
        const entry = brain.recordEntry({ repoId: repo.id, kind, modulePath, title, body, tags, outcome });
        return { content: [{ type: 'text', text: JSON.stringify(entry, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );

  registerTool(
    'codepulse_check_constitution',
    async ({
      repoPath,
      repoId,
      files,
      syncFirst
    }: {
      repoPath?: string;
      repoId?: string;
      files?: string[];
      syncFirst: boolean;
    }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const absRepo = repo.localPath ?? defaultRepoPath;
        if (syncFirst) {
          await syncRepoConstitution({ repoPath: absRepo });
        }
        let targetFiles = files ?? [];
        if (targetFiles.length === 0) {
          const git = new GitAdapter(absRepo);
          targetFiles = (await git.isGitRepo()) ? await git.listTrackedFiles() : [];
        }
        const res = await evaluateConstitutionRules({ repoPath: absRepo, files: targetFiles });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );
}
