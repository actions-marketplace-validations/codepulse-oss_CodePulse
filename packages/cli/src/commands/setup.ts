import path from 'node:path';
import { installAgentBridges, uninstallAgentBridges, type AgentPlatform } from '@codepulse-oss/mcp';
import { promptInteractiveInitChoices } from '../cli-ui.js';
import { installGitHooks, runStagedGitHook } from '../hooks.js';
import { runCodePulseInit } from '../init.js';

export async function runInitCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const prBot = Boolean(flags['pr-bot']);
  let aiProvider = typeof flags.provider === 'string' ? flags.provider : undefined;
  let withWorkflow = !flags['no-workflow'];
  let withHooks = prBot ? Boolean(flags['with-hooks']) : !flags['no-hooks'];

  if (flags.interactive && !flags.json && !flags.yes && process.stdout.isTTY && process.stdin.isTTY) {
    const answers = await promptInteractiveInitChoices(aiProvider || 'gemini');
    if (!answers) return;
    aiProvider = answers.aiProvider;
    withWorkflow = answers.withWorkflow;
    withHooks = answers.withHooks;
  }

  const res = await runCodePulseInit({
    repoPath,
    prBot,
    withWorkflow,
    withHooks,
    force: Boolean(flags.force),
    aiProvider
  });
  console.log(JSON.stringify(res, null, 2));
}

export async function runHookCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const sub = rest[0] ?? 'run';
  if (sub === 'install') {
    const target = flags['pre-push'] ? 'both' : 'pre-commit';
    const installed = await installGitHooks(repoPath, target);
    console.log(JSON.stringify({ installed }, null, 2));
    return;
  }
  const hookRes = await runStagedGitHook(repoPath);
  if (flags.json) {
    console.log(JSON.stringify(hookRes, null, 2));
  } else if (hookRes.passed) {
    console.log(`PASS: Scanned ${hookRes.scannedFiles} staged file(s) (0 tokens, 0 blockers).`);
  } else {
    console.error(`BLOCKED commit: ${hookRes.blockers.length} critical/high finding(s) in staged changes:`);
    for (const b of hookRes.blockers) {
      console.error(`  - [${b.severity.toUpperCase()}] ${b.file}:${b.line} (${b.ruleId}) ${b.message}`);
    }
  }
  if (!hookRes.passed) process.exitCode = 1;
}

export async function runInstallCommand(flags: Record<string, string | boolean>): Promise<void> {
  const platformFlag = typeof flags.platform === 'string' ? (flags.platform as AgentPlatform) : undefined;
  const dryRun = Boolean(flags['dry-run']);
  const workspacePath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();

  const results = await installAgentBridges({
    platforms: platformFlag ? [platformFlag] : undefined,
    workspacePath,
    dryRun,
    includeHooks: !flags['no-hooks']
  });
  console.log(JSON.stringify({ dryRun, results }, null, 2));
}

export async function runUninstallCommand(flags: Record<string, string | boolean>): Promise<void> {
  const platformFlag = typeof flags.platform === 'string' ? (flags.platform as AgentPlatform) : undefined;
  const workspacePath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const results = await uninstallAgentBridges({
    platforms: platformFlag ? [platformFlag] : undefined,
    workspacePath
  });
  console.log(JSON.stringify({ results }, null, 2));
}
