import fs from 'node:fs/promises';
import path from 'node:path';
import {
  CodePulseDatabase,
  EntitlementRegistry,
  verifyEnterpriseLicenseToken
} from '@codepulse-oss/core';
import { getDbPath } from '../args.js';

export async function runLicenseCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'status';
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));

  try {
    const registry = new EntitlementRegistry();
    const savedToken = db.getSetting<string>('enterprise.licenseToken', '');
    if (savedToken) {
      await registry.applyLicenseToken(savedToken, typeof flags['public-key'] === 'string' ? flags['public-key'] : undefined).catch(() => undefined);
    }

    const formatContext = () => {
      const ctx = registry.getContext();
      return {
        ...ctx,
        enabledEnterpriseCapabilities: Array.from(ctx.enabledEnterpriseCapabilities)
      };
    };

    if (action === 'verify' || action === 'apply') {
      const tokenArg =
        (typeof flags.token === 'string' && flags.token.trim()) ||
        (typeof flags.file === 'string' && (await fs.readFile(path.resolve(flags.file), 'utf8')).trim()) ||
        rest[1] ||
        '';
      if (!tokenArg) {
        throw new Error('Specify --token <jwt> or --file <license.jwt>.');
      }
      const pubKey =
        typeof flags['public-key'] === 'string'
          ? flags['public-key']
          : typeof flags['public-key-file'] === 'string'
            ? await fs.readFile(path.resolve(flags['public-key-file']), 'utf8')
            : undefined;
      const result = await verifyEnterpriseLicenseToken(tokenArg, pubKey);
      if (action === 'apply') {
        if (!result.valid) {
          throw new Error(`Cannot apply invalid license: ${result.error || 'verification failed'}`);
        }
        await registry.applyLicenseToken(tokenArg, pubKey);
        db.setSetting('enterprise.licenseToken', tokenArg);
      }
      console.log(JSON.stringify({ action, ...result, context: formatContext() }, null, 2));
      if (!result.valid) process.exitCode = 1;
      return;
    }

    if (action === 'clear') {
      db.setSetting('enterprise.licenseToken', '');
      const clean = new EntitlementRegistry().getContext();
      console.log(
        JSON.stringify(
          {
            cleared: true,
            context: {
              ...clean,
              enabledEnterpriseCapabilities: Array.from(clean.enabledEnterpriseCapabilities)
            }
          },
          null,
          2
        )
      );
      return;
    }

    console.log(JSON.stringify(formatContext(), null, 2));
  } finally {
    db.close();
  }
}
