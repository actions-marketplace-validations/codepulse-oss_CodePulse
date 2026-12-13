import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  getFlightRecorder,
  maskSecrets,
  resolveSafeDirectory,
  safeResolveInside,
  writeFileAtomic
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerDiagnosticsTools(ctx: McpToolContext): void {
  const { version, mcpError, registerTool } = ctx;

  registerTool(
    'codepulse_export_diagnostics',
    async ({
      exportDir,
      filename,
      limit,
      writeZip
    }: {
      exportDir?: string;
      filename?: string;
      limit: number;
      writeZip: boolean;
    }) => {
      try {
        const recorder = getFlightRecorder();
        const entries = recorder.getEntries({ limit });
        let zipPath: string | undefined;
        let zipBytes = 0;

        if (writeZip) {
          const rootDir = resolveSafeDirectory(
            exportDir || path.join(os.homedir(), '.codepulse', 'diagnostics')
          );
          await fs.mkdir(rootDir, { recursive: true });
          const cleanName = (filename || `codepulse-diagnostics-${Date.now()}.zip`).replace(/[^a-zA-Z0-9._-]/g, '_');
          const outName = cleanName.endsWith('.zip') ? cleanName : `${cleanName}.zip`;
          const target = safeResolveInside(rootDir, outName);
          const zipBytesBuf = await recorder.buildDiagnosticZip({
            appVersion: version,
            metadata: { exportedVia: 'mcp:codepulse_export_diagnostics' }
          });
          await writeFileAtomic(target, zipBytesBuf, rootDir);
          zipPath = target;
          zipBytes = zipBytesBuf.byteLength;
        }

        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  redacted: true,
                  entryCount: entries.length,
                  ...(zipPath ? { zipPath, zipBytes } : {}),
                  entries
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
}
