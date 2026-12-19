import fs from 'node:fs/promises';
import path from 'node:path';
import { resolveSafeDirectory, safeResolveInside, writeJsonAtomic } from '../utils/platform.js';

export type GuardrailHookPlatform = 'claude-code' | 'cursor' | 'windsurf' | 'antigravity';

export interface HookInstallResult {
  platform: GuardrailHookPlatform;
  filePath: string;
  installed: boolean;
}

const HOOK_CONFIG_PATHS: Record<GuardrailHookPlatform, string> = {
  'claude-code': '.claude/settings.json',
  cursor: '.cursor/hooks.json',
  windsurf: '.windsurf/hooks.json',
  antigravity: '.agents/hooks/codepulse-guard.json'
};

/**
 * 1-Click PreToolUse / PostToolUse Agent Guardrail hook installer & remover
 * for Claude Code, Cursor, Windsurf, & Antigravity.
 */
export async function installPreEditAgentHooks(options: {
  repoPath: string;
  platforms?: GuardrailHookPlatform[];
}): Promise<HookInstallResult[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const targets = options.platforms ?? ['claude-code', 'cursor', 'windsurf', 'antigravity'];
  const results: HookInstallResult[] = [];

  for (const platform of targets) {
    const rel = HOOK_CONFIG_PATHS[platform];
    const abs = safeResolveInside(safeRoot, rel);
    let existing: Record<string, unknown> = {};
    try {
      existing = JSON.parse(await fs.readFile(abs, 'utf8')) as Record<string, unknown>;
    } catch {
      existing = {};
    }

    if (platform === 'claude-code') {
      const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
      const next = {
        ...existing,
        hooks: {
          ...hooks,
          PreToolUse: [
            ...((Array.isArray(hooks.PreToolUse) ? hooks.PreToolUse : []).filter(
              (h: unknown) => !JSON.stringify(h).includes('@codepulse-oss/cli guard') && !JSON.stringify(h).includes('codepulse guard')
            )),
            {
              matcher: 'Edit|Write|MultiEdit',
              hooks: [{ type: 'command', command: 'npx --yes @codepulse-oss/cli guard preflight --json' }]
            }
          ],
          PostToolUse: [
            ...((Array.isArray(hooks.PostToolUse) ? hooks.PostToolUse : []).filter(
              (h: unknown) => !JSON.stringify(h).includes('@codepulse-oss/cli guard') && !JSON.stringify(h).includes('codepulse guard')
            )),
            {
              matcher: 'Edit|Write|MultiEdit',
              hooks: [{ type: 'command', command: 'npx --yes @codepulse-oss/cli guard verify --json' }]
            }
          ]
        }
      };
      await writeJsonAtomic(abs, next, safeRoot);
    } else if (platform === 'cursor' || platform === 'windsurf') {
      const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
      const existingBefore = Array.isArray(hooks.beforeFileEdit) ? hooks.beforeFileEdit : [];
      const existingAfter = Array.isArray(hooks.afterFileEdit) ? hooks.afterFileEdit : [];
      const isCodePulseEntry = (entry: unknown) => {
        const s = JSON.stringify(entry);
        return s.includes('codepulseManaged') || s.includes('@codepulse-oss/cli guard') || s.includes('codepulse guard');
      };
      const next = {
        version: 1,
        ...existing,
        hooks: {
          ...hooks,
          beforeFileEdit: [
            ...existingBefore.filter((entry) => !isCodePulseEntry(entry)),
            { command: 'npx --yes @codepulse-oss/cli guard preflight --json', codepulseManaged: true }
          ],
          afterFileEdit: [
            ...existingAfter.filter((entry) => !isCodePulseEntry(entry)),
            { command: 'npx --yes @codepulse-oss/cli guard verify --json', codepulseManaged: true }
          ]
        }
      };
      await writeJsonAtomic(abs, next, safeRoot);
    } else {
      const next = {
        schema: 'codepulse-guard/v1',
        codepulseManaged: true,
        preEditCommand: 'npx --yes @codepulse-oss/cli guard preflight --json',
        postEditCommand: 'npx --yes @codepulse-oss/cli guard verify --json',
        mcpTools: ['preflight_edit_guard', 'verify_agent_patch', 'sync_repo_constitution']
      };
      await writeJsonAtomic(abs, next, safeRoot);
    }

    results.push({ platform, filePath: rel, installed: true });
  }

  return results;
}

export async function removePreEditAgentHooks(options: {
  repoPath: string;
  platforms?: GuardrailHookPlatform[];
}): Promise<HookInstallResult[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const targets = options.platforms ?? ['claude-code', 'cursor', 'windsurf', 'antigravity'];
  const results: HookInstallResult[] = [];

  for (const platform of targets) {
    const rel = HOOK_CONFIG_PATHS[platform];
    const abs = safeResolveInside(safeRoot, rel);
    try {
      const raw = await fs.readFile(abs, 'utf8');
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (platform === 'antigravity' && parsed.codepulseManaged) {
        await fs.rm(abs, { force: true });
      } else if (parsed.hooks && typeof parsed.hooks === 'object') {
        const hooks = parsed.hooks as Record<string, unknown[]>;
        for (const key of Object.keys(hooks)) {
          if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
          if (Array.isArray(hooks[key])) {
            hooks[key] = hooks[key]!.filter((item) => !JSON.stringify(item).includes('codepulse'));
          }
        }
        await writeJsonAtomic(abs, parsed, safeRoot);
      }
    } catch {
      // Already absent
    }
    results.push({ platform, filePath: rel, installed: false });
  }

  return results;
}

export async function detectPreEditAgentHooks(repoPath: string): Promise<HookInstallResult[]> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const results: HookInstallResult[] = [];
  for (const platform of Object.keys(HOOK_CONFIG_PATHS) as GuardrailHookPlatform[]) {
    const rel = HOOK_CONFIG_PATHS[platform];
    let installed = false;
    try {
      const txt = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8');
      installed =
        txt.includes('@codepulse-oss/cli guard') ||
        txt.includes('codepulse guard') ||
        txt.includes('preflight_edit_guard');
    } catch {
      installed = false;
    }
    results.push({ platform, filePath: rel, installed });
  }
  return results;
}
