import os from 'node:os';
import path from 'node:path';
import envPaths from 'env-paths';

export interface CodePulseAppPaths {
  userData: string;
  config: string;
  cache: string;
  logs: string;
  sigstoreTuf: string;
}

/**
 * Resolve OS-native CodePulse application storage directories via `env-paths`
 * (`AppData\Roaming\CodePulse` / `Local` on Windows, XDG on Linux, `~/Library/...` on macOS),
 * while respecting explicit `CODEPULSE_USER_DATA_DIR` / legacy `~/.codepulse` overrides.
 */
export function resolveCodePulsePaths(): CodePulseAppPaths {
  const osPaths = envPaths('CodePulse', { suffix: '' });
  const envUserDir = process.env.CODEPULSE_USER_DATA_DIR?.trim();
  const envLogDir = process.env.CODEPULSE_LOG_DIR?.trim();
  const userData = envUserDir ? path.resolve(envUserDir) : osPaths.data;
  const logs = envLogDir ? path.resolve(envLogDir) : osPaths.log;
  const sigstoreTuf = process.env.CODEPULSE_SIGSTORE_TUF_CACHE?.trim()
    ? path.resolve(process.env.CODEPULSE_SIGSTORE_TUF_CACHE.trim())
    : path.join(envUserDir ? userData : path.join(os.homedir(), '.codepulse'), 'sigstore-tuf');

  return {
    userData,
    config: osPaths.config,
    cache: osPaths.cache,
    logs,
    sigstoreTuf
  };
}
