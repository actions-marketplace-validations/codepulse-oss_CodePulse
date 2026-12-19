import fs from 'node:fs/promises';
import path from 'node:path';

export const BOOLEAN_FLAGS = new Set([
  'local',
  'wait',
  'json',
  'dry-run',
  'no-hooks',
  'with-hooks',
  'force',
  'run-tests',
  'no-run',
  'estimate',
  'seo-geo',
  'post-pr',
  'opt-in',
  'tests',
  'staged',
  'stdio',
  'history',
  'no-workflow',
  'pr-bot',
  'pre-push',
  'party',
  'zen',
  'lan',
  'interactive',
  'yes',
  'enable-pglite',
  'no-pglite',
  'redact',
  'no-dast',
  'free',
  'refresh-models',
  'authorized',
  'include-build-artifacts',
  'verify-live-secrets',
  'help',
  'version'
]);

function isRepoInputLikeFast(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('-')) return false;
  if (/^https?:\/\//i.test(trimmed)) return true;
  return /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/i.test(trimmed);
}

export function parseArgs(argv: string[]): {
  command: string;
  rest: string[];
  flags: Record<string, string | boolean>;
} {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 2) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (!BOOLEAN_FLAGS.has(key) && next && !next.startsWith('--') && !(key === 'save-md' && isRepoInputLikeFast(next))) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v' || arg === '-V') {
      flags.version = true;
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] ?? 'help', rest: positionals.slice(1), flags };
}

/**
 * Normalize `--depth` CLI flags to documented tiers (`quick | standard | deep`),
 * silently mapping deprecated `exhaustive_fortress` alias to `deep`.
 */
export function normalizeCliAuditDepth(raw: unknown): 'quick' | 'standard' | 'deep' {
  if (raw === 'quick') return 'quick';
  if (raw === 'deep' || raw === 'exhaustive_fortress') return 'deep';
  return 'standard';
}

let cachedCliVersion: string | null = null;

export async function readPackageVersion(): Promise<string> {
  if (cachedCliVersion) return cachedCliVersion;
  try {
    const raw = await fs.readFile(new URL('../package.json', import.meta.url), 'utf8');
    const parsed = JSON.parse(raw) as { version?: string };
    cachedCliVersion = parsed.version?.trim() || '3.4.1';
  } catch {
    cachedCliVersion = '3.4.1';
  }
  return cachedCliVersion;
}

export function getDbPath(repoPath: string): string {
  return process.env.CODEPULSE_DB_PATH ?? path.join(repoPath, '.codepulse', 'codepulse.db');
}
