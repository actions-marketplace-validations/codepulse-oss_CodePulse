import path from 'node:path';
import { CodePulseDatabase } from '@codepulse-oss/core';
import { JobQueueManager, startStdioMcpServer } from '@codepulse-oss/mcp';
import { getDbPath } from '../args.js';

export async function runMcpCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));
  const queue = new JobQueueManager(db);
  await startStdioMcpServer({ db, queue, defaultRepoPath: repoPath });
}
