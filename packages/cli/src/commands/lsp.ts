import path from 'node:path';
import { startCodePulseLspServer } from '../lsp-server.js';

export async function runLspCommand(flags: Record<string, string | boolean>): Promise<void> {
  if (!flags.stdio) {
    // Allow default stdio mode even if omitted so IDE clients work seamlessly,
    // while keeping explicit `--stdio` flag documented cleanly.
    if (!process.argv.includes('--stdio')) {
      process.argv.push('--stdio');
    }
  }
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  startCodePulseLspServer({ defaultWorkspaceRoot: repoPath });
  // Keep stdio process alive until LSP stream closes
  await new Promise<void>((resolve) => {
    process.stdin.on('end', resolve);
    process.stdin.on('close', resolve);
  });
}
