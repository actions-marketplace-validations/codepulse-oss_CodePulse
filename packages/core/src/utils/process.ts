import spawn from 'cross-spawn';
import { execFile } from 'node:child_process';
import fsSync from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export interface CommandOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  stdin?: string;
  maxOutputBytes?: number;
  signal?: AbortSignal;
}

export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

/**
 * Kill a process tree safely on Windows (taskkill /T /F) and POSIX (process group kill).
 */
export async function killProcessTree(pid: number | undefined): Promise<void> {
  if (!pid || pid <= 0) return;
  if (process.platform === 'win32') {
    try {
      await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        timeout: 5000
      });
    } catch {
      try {
        process.kill(pid, 'SIGKILL');
      } catch {
        // Process already exited
      }
    }
    return;
  }

  try {
    process.kill(-pid, 'SIGTERM');
    await new Promise((r) => setTimeout(r, 250));
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already exited
    }
  }
}

/**
 * Execute an external CLI command safely across Windows 10/11 and Linux/macOS
 * without shell injection or hanging child processes.
 */
function resolveVerifiedSpawnBinary(command: string): string {
  if (!command || command.includes('\0')) {
    throw new Error('Invalid executable command');
  }
  const trimmed = command.trim();
  if (path.isAbsolute(trimmed) && path.resolve(trimmed) === path.resolve(process.execPath)) {
    return process.execPath;
  }
  const baseLower = path.basename(trimmed).toLowerCase();
  switch (baseLower) {
    case 'git':
      return 'git';
    case 'git.exe':
      return 'git.exe';
    case 'npm':
      return 'npm';
    case 'npm.cmd':
      return 'npm.cmd';
    case 'npx':
      return 'npx';
    case 'npx.cmd':
      return 'npx.cmd';
    case 'pnpm':
      return 'pnpm';
    case 'pnpm.cmd':
      return 'pnpm.cmd';
    case 'yarn':
      return 'yarn';
    case 'yarn.cmd':
      return 'yarn.cmd';
    case 'bun':
      return 'bun';
    case 'node':
    case 'node.exe':
      return process.execPath;
    case 'tsc':
      return 'tsc';
    case 'tsc.cmd':
      return 'tsc.cmd';
    case 'eslint':
      return 'eslint';
    case 'eslint.cmd':
      return 'eslint.cmd';
    case 'vitest':
      return 'vitest';
    case 'vitest.cmd':
      return 'vitest.cmd';
    case 'jest':
      return 'jest';
    case 'jest.cmd':
      return 'jest.cmd';
    case 'pytest':
      return 'pytest';
    case 'go':
      return 'go';
    case 'cargo':
      return 'cargo';
    case 'codepulse':
      return 'codepulse';
    case 'oxlint':
      return 'oxlint';
    case 'gh':
      return 'gh';
    case 'where':
      return 'where';
    case 'where.exe':
      return 'where.exe';
    case 'which':
      return 'which';
    case 'trivy':
      return 'trivy';
    case 'checkov':
      return 'checkov';
    case 'opengrep':
      return 'opengrep';
    case 'semgrep':
      return 'semgrep';
    case 'gitleaks':
      return 'gitleaks';
    case 'python':
      return 'python';
    case 'python3':
      return 'python3';
    case 'pip':
      return 'pip';
    case 'pip3':
      return 'pip3';
    case 'mvn':
      return 'mvn';
    case 'gradle':
      return 'gradle';
    case 'dotnet':
      return 'dotnet';
    default:
      throw new Error(`Unsafe or unrecognized executable rejected: ${baseLower}`);
  }
}

export function runCommand(
  command: string,
  args: string[],
  options: CommandOptions = {}
): Promise<CommandResult> {
  const {
    cwd = process.cwd(),
    env = process.env,
    timeoutMs = 60_000,
    stdin,
    maxOutputBytes = 8 * 1024 * 1024,
    signal
  } = options;

  if (signal?.aborted) {
    return Promise.reject(new DOMException('Command aborted', 'AbortError'));
  }

  let safeCommand: string;
  try {
    safeCommand = resolveVerifiedSpawnBinary(command);
  } catch (err) {
    return Promise.reject(err);
  }
  const safeArgs = args.map((a) => String(a).replace(/\0/g, ''));
  const resolvedCwdAbs = path.resolve(cwd);
  let safeCwd = resolvedCwdAbs;
  try {
    safeCwd = fsSync.realpathSync(resolvedCwdAbs);
  } catch {
    safeCwd = resolvedCwdAbs;
  }

  return new Promise((resolve, reject) => {
    const child = spawn(safeCommand, safeArgs, {
      cwd: safeCwd,
      env,
      shell: false,
      windowsHide: true,
      detached: process.platform !== 'win32',
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    let timedOut = false;

    const timer = timeoutMs > 0
      ? setTimeout(async () => {
          timedOut = true;
          await killProcessTree(child.pid);
        }, timeoutMs)
      : null;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      void killProcessTree(child.pid);
      cleanup();
      reject(new DOMException('Command aborted', 'AbortError'));
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const appendChunk = (target: Buffer[], chunk: Buffer) => {
      if (totalBytes >= maxOutputBytes) return;
      const remaining = maxOutputBytes - totalBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      target.push(slice);
      totalBytes += slice.length;
    };

    child.stdout?.on('data', (chunk: Buffer) => appendChunk(stdoutChunks, chunk));
    child.stderr?.on('data', (chunk: Buffer) => appendChunk(stderrChunks, chunk));

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        exitCode: code ?? (timedOut ? 124 : 1),
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        timedOut
      });
    });

    if (stdin !== undefined && child.stdin) {
      child.stdin.write(stdin);
      child.stdin.end();
    } else if (child.stdin) {
      child.stdin.end();
    }
  });
}

/**
 * Check if a binary exists on PATH in a cross-platform way.
 */
export async function commandExists(command: string): Promise<boolean> {
  try {
    const checker = process.platform === 'win32' ? 'where.exe' : 'which';
    const res = await runCommand(checker, [command], { timeoutMs: 3000 });
    return res.exitCode === 0 && res.stdout.trim().length > 0;
  } catch {
    return false;
  }
}

export const SAFE_DEVELOPER_ALLOWLIST = [
  'npm',
  'npx',
  'node',
  'git',
  'tsc',
  'eslint',
  'vitest',
  'jest',
  'pytest',
  'go',
  'cargo',
  'codepulse'
] as const;

export const TERMINAL_PRESETS = [
  { id: 'git-status', label: 'git status -s', command: 'git status -s' },
  { id: 'git-log', label: 'git log -n 8', command: 'git log --oneline -n 8' },
  { id: 'npm-test', label: 'npm test', command: 'npm test' },
  { id: 'tsc-check', label: 'npx tsc --noEmit', command: 'npx tsc --noEmit' },
  { id: 'codepulse-doctor', label: 'codepulse doctor', command: 'codepulse doctor' }
] as const;

const ALLOWED_TERMINAL_SET = new Set<string>(SAFE_DEVELOPER_ALLOWLIST);
const FORBIDDEN_TERMINAL_METACHARS_RE = /[;&|`$<>%\r\n\\]/;
const BANNED_DANGEROUS_FLAGS = new Set([
  '-e',
  '--eval',
  '-p',
  '--print',
  '-r',
  '--require',
  '--import',
  '--loader',
  'push',
  'force-push',
  'clean',
  'reset'
]);

const SECRET_CHILD_ENV_RE =
  /^(?:CODEPULSE_.*(?:KEY|TOKEN|SECRET|HEADERS|PASSWORD)|CODEPULSE_AI_PROF_.*|GITHUB_TOKEN|GH_TOKEN|GITHUB_APP_PRIVATE_KEY|GITHUB_WEBHOOK_SECRET|GITLAB_TOKEN|BITBUCKET_TOKEN|AZURE_DEVOPS_PAT|GITEA_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GROQ_API_KEY|CEREBRAS_API_KEY|DEEPSEEK_API_KEY|MISTRAL_API_KEY|XAI_API_KEY|TOGETHER_API_KEY|OPENROUTER_API_KEY)$/i;

/**
 * Build a sanitized child-process environment that preserves PATH/SystemRoot/HOME
 * while stripping decrypted CodePulse vault & AI/Git provider credentials.
 */
export function buildChildSafeEnv(
  baseEnv: NodeJS.ProcessEnv = process.env,
  extra?: NodeJS.ProcessEnv
): NodeJS.ProcessEnv {
  const safe: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    if (SECRET_CHILD_ENV_RE.test(k)) continue;
    safe[k] = v;
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined) safe[k] = v;
    }
  }
  return safe;
}

function resolveAllowlistedBinary(binRaw: string): string {
  switch (binRaw) {
    case 'npm':
      return process.platform === 'win32' ? 'npm.cmd' : 'npm';
    case 'npx':
      return process.platform === 'win32' ? 'npx.cmd' : 'npx';
    case 'node':
      return process.execPath;
    case 'git':
      return 'git';
    case 'tsc':
      return 'tsc';
    case 'eslint':
      return 'eslint';
    case 'vitest':
      return 'vitest';
    case 'jest':
      return 'jest';
    case 'pytest':
      return 'pytest';
    case 'go':
      return 'go';
    case 'cargo':
      return 'cargo';
    case 'codepulse':
      return 'codepulse';
    default:
      throw new Error(`Command "${binRaw}" is not in the safe developer allowlist.`);
  }
}

/**
 * Validate and tokenize a safe developer terminal command using the strict binary allowlist,
 * blocking shell metacharacters, path traversal, and dangerous eval/mutating flags.
 */
export function parseSafeDeveloperCommand(raw: string): {
  bin: string;
  executable: string;
  args: string[];
  commandName: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Command is empty.');
  if (FORBIDDEN_TERMINAL_METACHARS_RE.test(trimmed)) {
    throw new Error('Shell metacharacters (;, &, |, `, $, %, <, >) are blocked for security.');
  }

  const tokens =
    trimmed.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)?.map((t) =>
      (t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")) ? t.slice(1, -1) : t
    ) ?? [];

  const binRaw = (tokens[0] ?? '').toLowerCase();
  let args = tokens.slice(1);
  if (!ALLOWED_TERMINAL_SET.has(binRaw)) {
    throw new Error(
      `Command "${binRaw}" is not in the safe developer allowlist (${SAFE_DEVELOPER_ALLOWLIST.join(', ')}).`
    );
  }
  for (const arg of args) {
    if (arg.includes('..') || FORBIDDEN_TERMINAL_METACHARS_RE.test(arg)) {
      throw new Error(`Unsafe argument "${arg}" blocked.`);
    }
    const lowerArg = arg.toLowerCase();
    const flagKey = lowerArg.includes('=') ? lowerArg.slice(0, lowerArg.indexOf('=')) : lowerArg;
    if (
      binRaw === 'node' &&
      (BANNED_DANGEROUS_FLAGS.has(flagKey) ||
        /^-(?:e|p|r).+/.test(lowerArg) ||
        lowerArg.startsWith('--experimental-loader') ||
        lowerArg.startsWith('--inspect'))
    ) {
      throw new Error(`Inline-eval or loader flag "${arg}" is blocked in Cockpit terminal.`);
    }
    if (
      binRaw === 'git' &&
      (BANNED_DANGEROUS_FLAGS.has(flagKey) ||
        flagKey === '-c' ||
        lowerArg.startsWith('-c') ||
        flagKey === '--config-env')
    ) {
      throw new Error(`Mutating or config-override git flag "${arg}" is blocked in Cockpit terminal.`);
    }
    if (binRaw === 'npx' && (flagKey === '-y' || flagKey === '--yes' || flagKey === '-p' || flagKey === '--package')) {
      throw new Error(`Remote package auto-install flag "${arg}" is blocked for npx.`);
    }
  }
  if (binRaw === 'npx' && !args.includes('--no-install')) {
    args = ['--no-install', ...args];
  }
  if (binRaw === 'npm' && (args[0] === 'publish' || args[0] === 'exec')) {
    throw new Error(`\`npm ${args[0]}\` is blocked inside the Cockpit terminal.`);
  }

  const resolvedBin = resolveAllowlistedBinary(binRaw);

  return { bin: resolvedBin, executable: resolvedBin, args, commandName: binRaw };
}
